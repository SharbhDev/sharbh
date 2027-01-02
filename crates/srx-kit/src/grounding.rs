//! Pure, `wasm32`-clean candidate extraction for render-time reply grounding and `ToolWhy`
//! sanitization (`design/grounding.md`, `P-04`, `K-INV-12`).

use crate::secret_compat::{LinearSecretMatcher, SecretMatcher, is_bidi_or_invisible_control};
use srx_proto::{
    GroundingCandidate, GroundingCandidateKind, MAX_GROUNDING_CANDIDATES, MAX_TOOL_WHY_BYTES,
    ToolWhyError, validate_tool_why_syntax,
};
use std::collections::BTreeSet;

fn is_url_like(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("ssh://")
        || lower.starts_with("ftp://")
        || lower.starts_with("mailto:")
}

fn has_unsafe_char(token: &str) -> bool {
    token
        .chars()
        .any(|ch| ch.is_control() || is_bidi_or_invisible_control(ch))
}

fn is_safe_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains('#')
        || is_url_like(path)
    {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return false;
    }
    path.contains('/') || (path.contains('.') && !path.starts_with('.'))
}

fn parse_file_line(token: &str) -> bool {
    let mut parts = token.rsplitn(3, ':');
    let Some(last) = parts.next() else {
        return false;
    };
    if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(n1) = last.parse::<u32>() else {
        return false;
    };
    if n1 == 0 {
        return false;
    }
    let Some(second) = parts.next() else {
        return false;
    };
    if let Some(third) = parts.next() {
        // path:line:col
        if second.is_empty() || !second.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(line) = second.parse::<u32>() else {
            return false;
        };
        return line > 0 && is_safe_rel_path(third);
    }
    // path:line
    is_safe_rel_path(second)
}

fn is_symbol_ref(token: &str) -> bool {
    if !token.contains("::") || token.starts_with("::") || token.ends_with("::") {
        return false;
    }
    token
        .split("::")
        .all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn is_cli_flag_token(token: &str) -> bool {
    let trimmed = token.trim();
    if !trimmed.starts_with("srx ") && !trimmed.starts_with("srx\t") {
        return false;
    }
    trimmed.split_whitespace().any(|part| {
        part.starts_with("--")
            && part.len() > 2
            && part[2..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn classify_candidate(raw: &str) -> Option<(GroundingCandidateKind, String)> {
    let token = raw.trim().trim_matches(|c| matches!(c, ',' | ';' | ')' | '('));
    if token.is_empty() || token.len() > 256 || has_unsafe_char(token) || is_url_like(token) {
        return None;
    }
    if is_cli_flag_token(token) {
        return Some((GroundingCandidateKind::CliFlag, token.to_owned()));
    }
    if token.contains(' ') || token.contains('\t') {
        return None;
    }
    if parse_file_line(token) {
        return Some((GroundingCandidateKind::FileLine, token.to_owned()));
    }
    if is_symbol_ref(token) {
        return Some((GroundingCandidateKind::SymbolRef, token.to_owned()));
    }
    if !token.contains(':') && is_safe_rel_path(token) {
        return Some((GroundingCandidateKind::FilePath, token.to_owned()));
    }
    None
}

fn push_candidate(
    out: &mut Vec<GroundingCandidate>,
    seen: &mut BTreeSet<(GroundingCandidateKind, String)>,
    raw: &str,
    byte_start: usize,
    byte_end: usize,
) {
    if out.len() >= MAX_GROUNDING_CANDIDATES {
        return;
    }
    let Some((kind, token)) = classify_candidate(raw) else {
        return;
    };
    if !seen.insert((kind, token.clone())) {
        return;
    }
    out.push(GroundingCandidate {
        kind,
        token,
        byte_start: u32::try_from(byte_start).unwrap_or(u32::MAX),
        byte_end: u32::try_from(byte_end).unwrap_or(u32::MAX),
    });
}

/// Extracts up to [`MAX_GROUNDING_CANDIDATES`] deduplicated citations from backticked inline
/// spans and fenced code blocks inside a sealed Markdown block.
///
/// Pure and `wasm32`-clean: performs no filesystem, index, or network I/O.
#[must_use]
pub fn extract_grounding_candidates(markdown: &str) -> Vec<GroundingCandidate> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let bytes = markdown.as_bytes();
    let mut offset = 0usize;
    let mut in_fence = false;

    for raw_line in markdown.split_inclusive('\n') {
        let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let line_no_cr = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line_no_cr.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            offset = offset.saturating_add(raw_line.len());
            continue;
        }
        if in_fence {
            if is_cli_flag_token(trimmed) {
                let start = offset.saturating_add(line_no_cr.len().saturating_sub(trimmed.len()));
                push_candidate(
                    &mut out,
                    &mut seen,
                    trimmed,
                    start,
                    start.saturating_add(trimmed.len()),
                );
            } else {
                let mut rel = 0usize;
                for word in line_no_cr.split_whitespace() {
                    if let Some(pos) = line_no_cr[rel..].find(word) {
                        let start = offset.saturating_add(rel).saturating_add(pos);
                        let end = start.saturating_add(word.len());
                        push_candidate(&mut out, &mut seen, word, start, end);
                        rel = rel.saturating_add(pos).saturating_add(word.len());
                    }
                }
            }
        } else {
            let mut idx = 0usize;
            while idx < line_no_cr.len() {
                if bytes.get(offset + idx) == Some(&b'`') {
                    let span_start = idx + 1;
                    if let Some(rel_end) = line_no_cr[span_start..].find('`') {
                        let span_end = span_start + rel_end;
                        let inner = &line_no_cr[span_start..span_end];
                        push_candidate(
                            &mut out,
                            &mut seen,
                            inner,
                            offset.saturating_add(span_start),
                            offset.saturating_add(span_end),
                        );
                        idx = span_end + 1;
                        continue;
                    }
                    break;
                }
                idx += line_no_cr[idx..].chars().next().map_or(1, char::len_utf8);
            }
        }
        if out.len() >= MAX_GROUNDING_CANDIDATES {
            break;
        }
        offset = offset.saturating_add(raw_line.len());
    }
    out
}

/// Truncates `text` cleanly at a UTF-8 character boundary to at most `max_bytes`.
#[must_use]
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Validates syntactic bounds on `raw` and scrubs secrets using [`LinearSecretMatcher`] (`K-INV-12`).
pub fn sanitize_and_validate_tool_why(raw: &str) -> Result<String, ToolWhyError> {
    let validated = validate_tool_why_syntax(raw)?;
    let (redacted, _) = LinearSecretMatcher::new().redact(&validated);
    let trimmed = truncate_utf8_bytes(redacted.trim(), MAX_TOOL_WHY_BYTES);
    if trimmed.is_empty() {
        return Err(ToolWhyError::Empty);
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_file_line_path_symbol_and_cli_flag_and_skips_urls_and_traversal() {
        let md = "See `crates/srx-kit/src/ref_uri.rs:42`, `crates/srx-proto/src/lib.rs`, \
`SrxRefUri::parse`, `srx foo --bogus`, `https://example.com/a/b.rs`, `../secret/file.rs`, \
and `bad\u{202E}/file.rs`.\n\
```sh\n\
srx inspect --json\n\
```\n";
        let got = extract_grounding_candidates(md);
        let pairs: Vec<(GroundingCandidateKind, &str)> = got
            .iter()
            .map(|c| (c.kind, c.token.as_str()))
            .collect();
        assert!(pairs.contains(&(
            GroundingCandidateKind::FileLine,
            "crates/srx-kit/src/ref_uri.rs:42"
        )));
        assert!(pairs.contains(&(
            GroundingCandidateKind::FilePath,
            "crates/srx-proto/src/lib.rs"
        )));
        assert!(pairs.contains(&(GroundingCandidateKind::SymbolRef, "SrxRefUri::parse")));
        assert!(pairs.contains(&(GroundingCandidateKind::CliFlag, "srx foo --bogus")));
        assert!(pairs.contains(&(GroundingCandidateKind::CliFlag, "srx inspect --json")));
        assert!(!got.iter().any(|c| c.token.contains("example.com")));
        assert!(!got.iter().any(|c| c.token.contains("..")));
        assert!(!got.iter().any(|c| c.token.contains('\u{202E}')));
    }

    #[test]
    fn caps_extracted_candidates_at_128_and_handles_multibyte_utf8() {
        let mut md = String::from("Prefix café 🚀 ");
        for i in 0..160 {
            md.push_str(&format!("`dir/file_{i}.rs` "));
        }
        let got = extract_grounding_candidates(&md);
        assert_eq!(got.len(), MAX_GROUNDING_CANDIDATES);
    }

    #[test]
    fn sanitize_and_validate_tool_why_redacts_secrets_and_checks_bounds() {
        let secret = "update config using ghp_1234567890abcdefghij1234567890123456 token";
        let cleaned = sanitize_and_validate_tool_why(secret).expect("valid scrubbed why");
        assert!(!cleaned.contains("ghp_1234567890"));
        assert!(cleaned.len() <= MAX_TOOL_WHY_BYTES);
        assert!(sanitize_and_validate_tool_why("").is_err());
        assert!(sanitize_and_validate_tool_why("line1\nline2").is_err());
    }
}
