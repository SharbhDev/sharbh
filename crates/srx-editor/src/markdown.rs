//! Safe Markdown WYSIWYG/LaTeX parser with `600 KiB` auto-raw fallback (`FF-051`).
//!
//! Blocks raw HTML tags, `javascript:`/`data:` link schemes, dangerous TeX
//! primitives, and excessive brace nesting with zero script execution.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum byte size parsed into structured WYSIWYG blocks (`600 KiB`).
pub const MAX_MARKDOWN_WYSIWYG_BYTES: usize = 600 * 1024;
/// Maximum brace nesting depth permitted inside LaTeX math expressions.
pub const MAX_LATEX_NESTING_DEPTH: usize = 32;

/// Returns `true` for Unicode BiDi overrides and invisible spoofing controls.
pub(crate) const fn is_unsafe_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

const BLOCKED_TEX_COMMANDS: &[&str] = &[
    "\\write18",
    "\\write",
    "\\read",
    "\\newread",
    "\\newwrite",
    "\\input",
    "\\include",
    "\\verbatiminput",
    "\\lstinputlisting",
    "\\openout",
    "\\openin",
    "\\catcode",
    "\\def",
    "\\edef",
    "\\gdef",
    "\\xdef",
    "\\let",
    "\\futurelet",
    "\\expandafter",
    "\\scantokens",
    "\\directlua",
    "\\luaexec",
    "\\usepackage",
    "\\csname",
    "\\immediate",
    "\\special",
    "\\htmlstyle",
    "\\htmlclass",
    "\\htmlid",
    "\\htmldata",
    "\\includegraphics",
    "\\newcommand",
    "\\renewcommand",
    "\\providecommand",
];

const BLOCKED_SCHEMES: &[&str] = &["javascript:", "vbscript:", "data:", "file:"];
const BODY_STRIP_HTML_TAGS: &[&str] = &["script", "style", "iframe", "object", "svg", "math"];

/// Sanitized block emitted by [`parse_safe_markdown`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarkdownBlock {
    Heading { level: u8, text: String },
    Paragraph(String),
    CodeFence { lang: String, body: String },
    MermaidFence(String),
    MathBlock(String),
    ListItem(String),
    RawFallback { reason: String, raw_bytes: usize },
}

/// Output of [`parse_safe_markdown`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMarkdownDoc {
    pub blocks: Vec<MarkdownBlock>,
    pub fell_back_to_raw: bool,
    pub inline_math_count: usize,
    pub stripped_html_count: usize,
}

/// Errors returned by [`sanitize_latex_expr`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MarkdownError {
    #[error("dangerous TeX primitive rejected: {command}")]
    BlockedTexCommand { command: &'static str },
    #[error("dangerous TeX URL scheme rejected")]
    BlockedTexUrl,
    #[error("LaTeX brace nesting exceeds {MAX_LATEX_NESTING_DEPTH}")]
    LatexNestingExceeded,
}

fn has_unsafe_tex_url(lower: &str) -> bool {
    for cmd in ["\\url", "\\href"] {
        for (idx, _) in lower.match_indices(cmd) {
            let after = idx + cmd.len();
            if lower[after..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            {
                continue;
            }
            let mut rest = lower[after..].trim_start();
            while let Some(after_opt) = rest.strip_prefix('[') {
                let mut bdepth = 1usize;
                let mut consumed = 0usize;
                for (off, ch) in after_opt.char_indices() {
                    if ch == '[' {
                        bdepth += 1;
                    } else if ch == ']' {
                        bdepth -= 1;
                        if bdepth == 0 {
                            consumed = off + ch.len_utf8();
                            break;
                        }
                    }
                }
                if consumed == 0 {
                    rest = "";
                    break;
                }
                rest = after_opt[consumed..].trim_start();
            }
            let Some(after_brace) = rest.strip_prefix('{') else {
                continue;
            };
            let mut depth = 1usize;
            let mut normalized = String::new();
            for ch in after_brace.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if !ch.is_ascii_whitespace()
                    && !ch.is_control()
                    && !is_unsafe_invisible_or_bidi(ch)
                {
                    normalized.push(ch);
                }
            }
            if BLOCKED_SCHEMES
                .iter()
                .any(|scheme| normalized.starts_with(scheme))
            {
                return true;
            }
        }
    }
    false
}

/// Validates and returns a safe LaTeX math expression with zero dangerous primitives.
pub fn sanitize_latex_expr(expr: &str) -> Result<String, MarkdownError> {
    let lower = expr.to_ascii_lowercase();
    for cmd in BLOCKED_TEX_COMMANDS {
        for (idx, _) in lower.match_indices(cmd) {
            let after = idx + cmd.len();
            let boundary_ok = lower[after..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphabetic());
            if boundary_ok {
                return Err(MarkdownError::BlockedTexCommand { command: cmd });
            }
        }
    }
    if has_unsafe_tex_url(&lower) {
        return Err(MarkdownError::BlockedTexUrl);
    }
    let mut depth = 0usize;
    let mut escaped = false;
    for ch in expr.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '{' {
            depth += 1;
            if depth > MAX_LATEX_NESTING_DEPTH {
                return Err(MarkdownError::LatexNestingExceeded);
            }
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
        }
    }
    Ok(expr.trim().to_owned())
}

/// Parses Markdown into safe blocks; drops to `RawFallback` above `600 KiB`.
pub fn parse_safe_markdown(input: &str) -> ParsedMarkdownDoc {
    if input.len() > MAX_MARKDOWN_WYSIWYG_BYTES {
        return ParsedMarkdownDoc {
            blocks: vec![MarkdownBlock::RawFallback {
                reason: format!(
                    "markdown size {} B exceeds {} B WYSIWYG cap",
                    input.len(),
                    MAX_MARKDOWN_WYSIWYG_BYTES
                ),
                raw_bytes: input.len(),
            }],
            fell_back_to_raw: true,
            inline_math_count: 0,
            stripped_html_count: 0,
        };
    }

    let mut blocks = Vec::new();
    let mut inline_math_count = 0usize;
    let mut stripped_html_count = 0usize;

    let lines: Vec<&str> = input.lines().collect();
    let mut i = 0usize;
    let mut active_html_block: Option<&'static str> = None;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if active_html_block.is_some() {
            let (safe, math_n, html_n) =
                sanitize_inline_text_stateful(trimmed, &mut active_html_block);
            inline_math_count += math_n;
            stripped_html_count += html_n;
            if !safe.is_empty() {
                blocks.push(MarkdownBlock::Paragraph(safe));
            }
            i += 1;
            continue;
        }

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        if let Some(after_fence) = trimmed.strip_prefix("```") {
            let lang = after_fence.trim().to_ascii_lowercase();
            let mut body_lines = Vec::new();
            i += 1;
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                body_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            let body = body_lines.join("\n");
            if lang == "mermaid" {
                blocks.push(MarkdownBlock::MermaidFence(body));
            } else {
                blocks.push(MarkdownBlock::CodeFence { lang, body });
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("$$") {
            let mut math_buf = Vec::new();
            if let Some(inline_body) = rest.strip_suffix("$$")
                && rest.len() >= 2
            {
                math_buf.push(inline_body);
                i += 1;
            } else {
                if !rest.is_empty() {
                    math_buf.push(rest);
                }
                i += 1;
                while i < lines.len() {
                    let cur = lines[i].trim();
                    if let Some(before) = cur.strip_suffix("$$") {
                        if !before.is_empty() {
                            math_buf.push(before);
                        }
                        i += 1;
                        break;
                    }
                    math_buf.push(cur);
                    i += 1;
                }
            }
            let raw_math = math_buf.join("\n");
            match sanitize_latex_expr(&raw_math) {
                Ok(safe) => blocks.push(MarkdownBlock::MathBlock(safe)),
                Err(err) => {
                    blocks.push(MarkdownBlock::Paragraph(format!("[blocked-math: {err}]")));
                }
            }
            continue;
        }

        let hash_count = trimmed.bytes().take_while(|b| *b == b'#').count();
        if (1..=6).contains(&hash_count) && trimmed.as_bytes().get(hash_count) == Some(&b' ') {
            let (safe, math_n, html_n) =
                sanitize_inline_text_stateful(&trimmed[hash_count + 1..], &mut active_html_block);
            inline_math_count += math_n;
            stripped_html_count += html_n;
            blocks.push(MarkdownBlock::Heading {
                level: hash_count as u8,
                text: safe,
            });
            i += 1;
            continue;
        }

        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            let (safe, math_n, html_n) =
                sanitize_inline_text_stateful(item, &mut active_html_block);
            inline_math_count += math_n;
            stripped_html_count += html_n;
            blocks.push(MarkdownBlock::ListItem(safe));
            i += 1;
            continue;
        }

        let (safe, math_n, html_n) = sanitize_inline_text_stateful(trimmed, &mut active_html_block);
        inline_math_count += math_n;
        stripped_html_count += html_n;
        if !safe.is_empty() {
            blocks.push(MarkdownBlock::Paragraph(safe));
        }
        i += 1;
    }

    ParsedMarkdownDoc {
        blocks,
        fell_back_to_raw: false,
        inline_math_count,
        stripped_html_count,
    }
}

fn sanitize_inline_text_stateful(
    input: &str,
    active_html_block: &mut Option<&'static str>,
) -> (String, usize, usize) {
    let (no_html, stripped_html_count, next_active) =
        strip_raw_html_stateful(input, *active_html_block);
    *active_html_block = next_active;
    let neutralized = neutralize_unsafe_links(&no_html);
    let (final_text, inline_math_count) = sanitize_inline_math(&neutralized);
    (
        final_text.trim().to_owned(),
        inline_math_count,
        stripped_html_count,
    )
}

fn extract_html_tag_name(raw_tag: &str) -> &str {
    let trimmed = raw_tag.trim_start();
    let end = trimmed
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .count();
    &trimmed[..end]
}

fn find_closing_html_tag(rest_lower: &str, tag_name: &str) -> Option<(usize, usize)> {
    let needle = format!("</{tag_name}");
    for (idx, _) in rest_lower.match_indices(&needle) {
        let mut cursor = idx + needle.len();
        while cursor < rest_lower.len() && rest_lower.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if rest_lower.as_bytes().get(cursor) == Some(&b'>') {
            return Some((idx, cursor + 1));
        }
    }
    None
}

pub(crate) fn strip_raw_html(input: &str) -> (String, usize) {
    let (out, stripped, _) = strip_raw_html_stateful(input, None);
    (out, stripped)
}

fn strip_raw_html_stateful(
    input: &str,
    mut active_tag: Option<&'static str>,
) -> (String, usize, Option<&'static str>) {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut stripped = 0usize;
    let mut pos = 0usize;

    while pos < input.len() {
        if let Some(tag) = active_tag {
            if let Some((_, end_rel)) = find_closing_html_tag(&lower[pos..], tag) {
                pos += end_rel;
                active_tag = None;
                stripped += 1;
                continue;
            }
            break;
        }
        let Some(rel_lt) = input[pos..].find('<') else {
            out.push_str(&input[pos..]);
            break;
        };
        out.push_str(&input[pos..pos + rel_lt]);
        let lt_pos = pos + rel_lt;
        let after_lt = lt_pos + 1;
        let Some(rel_gt) = input[after_lt..].find('>') else {
            out.push_str(&input[lt_pos..]);
            break;
        };
        let gt_pos = after_lt + rel_gt;
        let tag_lower = lower[after_lt..gt_pos].trim();
        let tag_name = extract_html_tag_name(tag_lower);
        let self_closing = tag_lower.ends_with('/');
        stripped += 1;
        pos = gt_pos + 1;
        if !self_closing
            && let Some(&matched) = BODY_STRIP_HTML_TAGS.iter().find(|&&t| t == tag_name)
        {
            active_tag = Some(matched);
        }
    }
    (out, stripped, active_tag)
}

fn decode_html_entity(bytes: &[u8]) -> Option<(char, usize)> {
    if bytes.starts_with(b"&colon;") {
        return Some((':', 7));
    }
    if bytes.starts_with(b"&tab;") {
        return Some(('\t', 5));
    }
    if bytes.starts_with(b"&newline;") {
        return Some(('\n', 9));
    }
    if bytes.len() < 3 || bytes[0] != b'&' || bytes[1] != b'#' {
        return None;
    }
    let (is_hex, mut idx) = if bytes[2] == b'x' || bytes[2] == b'X' {
        (true, 3)
    } else {
        (false, 2)
    };
    let radix = if is_hex { 16u32 } else { 10u32 };
    let mut val: u32 = 0;
    let mut saw_digit = false;
    let mut overflowed = false;
    while idx < bytes.len() {
        let digit = match bytes[idx] {
            b'0'..=b'9' => u32::from(bytes[idx] - b'0'),
            b'a'..=b'f' if is_hex => u32::from(bytes[idx] - b'a' + 10),
            b'A'..=b'F' if is_hex => u32::from(bytes[idx] - b'A' + 10),
            _ => break,
        };
        saw_digit = true;
        if !overflowed {
            match val.checked_mul(radix).and_then(|v| v.checked_add(digit)) {
                Some(next) if next <= 0x10_FFFF => val = next,
                _ => overflowed = true,
            }
        }
        idx += 1;
    }
    if !saw_digit || overflowed {
        return None;
    }
    if idx < bytes.len() && bytes[idx] == b';' {
        idx += 1;
    }
    let ch = char::from_u32(val)?;
    Some((ch.to_ascii_lowercase(), idx))
}

fn match_obfuscated_scheme(rest_lower: &str) -> Option<usize> {
    let bytes = rest_lower.as_bytes();
    for scheme in BLOCKED_SCHEMES {
        let sbytes = scheme.as_bytes();
        let (first_ch, mut bi) = if let Some((decoded, consumed)) = decode_html_entity(bytes) {
            (decoded, consumed)
        } else {
            let ch = rest_lower.chars().next()?;
            (ch, ch.len_utf8())
        };
        if !first_ch.is_ascii() || first_ch as u8 != sbytes[0] {
            continue;
        }
        let mut si = 1usize;
        while bi < bytes.len() {
            let (ch, step) = if let Some((decoded, consumed)) = decode_html_entity(&bytes[bi..]) {
                (decoded, consumed)
            } else {
                let Some(c) = rest_lower[bi..].chars().next() else {
                    break;
                };
                (c, c.len_utf8())
            };
            if ch.is_ascii_whitespace() || ch.is_control() || is_unsafe_invisible_or_bidi(ch) {
                bi += step;
                continue;
            }
            if ch.is_ascii() && ch as u8 == sbytes[si] {
                bi += step;
                si += 1;
                if si == sbytes.len() {
                    return Some(bi);
                }
            } else {
                break;
            }
        }
    }
    None
}

pub(crate) fn neutralize_unsafe_links(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let left_ok = i == 0
            || !input[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if left_ok && let Some(scheme_len) = match_obfuscated_scheme(&lower[i..]) {
            out.push_str("[blocked-scheme]");
            i += scheme_len;
            while i < input.len() {
                let Some(ch) = input[i..].chars().next() else {
                    break;
                };
                if ch.is_whitespace() || matches!(ch, ')' | '"' | '\'' | '>') {
                    break;
                }
                i += ch.len_utf8();
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        backslashes += 1;
        j -= 1;
    }
    backslashes % 2 == 1
}

fn find_unescaped_dollar(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'$' && !is_escaped_at(bytes, j) {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn sanitize_inline_math(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && !is_escaped_at(bytes, i)
            && let Some(end_idx) = find_unescaped_dollar(input, i + 1)
        {
            let expr = &input[i + 1..end_idx];
            if !expr.trim().is_empty() {
                count += 1;
                match sanitize_latex_expr(expr) {
                    Ok(safe) => {
                        out.push('$');
                        out.push_str(&safe);
                        out.push('$');
                    }
                    Err(err) => {
                        out.push_str(&format!("[blocked-math: {err}]"));
                    }
                }
                i = end_idx + 1;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralize_blocks_zero_padded_semicolonless_and_named_html_entities() {
        let cases = [
            "[z](&#0000000106;avascript:alert(1))",
            "[x](&#x00000006a;avascript:alert(2))",
            "[s](&#106&#97&#118&#97&#115&#99&#114&#105&#112&#116&#58alert(3))",
            "[c](javascript&colon;alert(4))",
            "[t](java&tab;script&colon;alert(5))",
            "[n](java&newline;script&colon;alert(6))",
        ];
        for input in cases {
            let doc = parse_safe_markdown(input);
            let rendered = format!("{:?}", doc.blocks);
            assert!(
                rendered.contains("[blocked-scheme]"),
                "expected scheme neutralization for: {input}, got: {rendered}"
            );
            assert!(
                !rendered.contains("alert("),
                "payload leaked for: {input}, got: {rendered}"
            );
        }

        let safe = parse_safe_markdown("metadata:value and a &amp; b");
        let safe_rendered = format!("{:?}", safe.blocks);
        assert!(safe_rendered.contains("metadata:value"));
        assert!(!safe_rendered.contains("[blocked-scheme]"));
    }
}
