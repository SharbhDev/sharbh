//! Deterministic `SARIF 2.1.0` serializer for `srx-lint` diagnostics.

use crate::{LintError, LintSeverity, STE_RULE_CATALOG, SteDiagnostic};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Serializes diagnostics to deterministic pretty-printed `SARIF 2.1.0` JSON.
pub fn to_sarif_json(diagnostics: &[SteDiagnostic]) -> Result<String, LintError> {
    let empty = BTreeMap::new();
    to_sarif_json_with_sources(diagnostics, &empty)
}

/// Maximum number of diagnostics serialized into one SARIF document.
const MAX_SARIF_RESULTS: usize = 100_000;

fn strip_ansi_and_invisible(raw: &str, keep_ws_controls: bool, map_backslash: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('\x40'..='\x7E').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            for next in chars.by_ref() {
                if ('\x40'..='\x7E').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            while let Some(next) = chars.next() {
                if next == '\x07' || next == '\u{009C}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if crate::is_invisible_format(c)
            || ('\u{0080}'..='\u{009F}').contains(&c)
            || matches!(c, '\u{2028}' | '\u{2029}')
        {
            continue;
        }
        if c.is_control() && !(keep_ws_controls && matches!(c, '\n' | '\r' | '\t')) {
            continue;
        }
        if map_backslash && c == '\\' {
            out.push('/');
        } else {
            out.push(c);
        }
    }
    out
}

fn sanitize_sarif_uri(raw: &str) -> String {
    strip_ansi_and_invisible(raw, false, true)
}

fn sanitize_sarif_text(raw: &str) -> String {
    strip_ansi_and_invisible(raw, true, false)
}

/// Serializes diagnostics to `SARIF 2.1.0` JSON with optional 1-based line and column fields.
pub fn to_sarif_json_with_sources(
    diagnostics: &[SteDiagnostic],
    sources: &BTreeMap<String, &str>,
) -> Result<String, LintError> {
    if diagnostics.len() > MAX_SARIF_RESULTS {
        return Err(LintError::EngineFailure(format!(
            "SARIF result count exceeds {MAX_SARIF_RESULTS}"
        )));
    }
    let rules: Vec<Value> = STE_RULE_CATALOG
        .iter()
        .map(|spec| {
            json!({
                "id": spec.rule_id,
                "name": spec.name,
                "shortDescription": { "text": spec.short_description },
                "help": { "text": spec.help },
                "defaultConfiguration": {
                    "level": sarif_level(spec.default_severity),
                }
            })
        })
        .collect();

    // Resolve all line/column coordinates in a single forward sweep per source file (O(N + D log D)).
    let resolved_coords = resolve_all_line_cols(diagnostics, sources);

    let results: Vec<Value> = diagnostics
        .iter()
        .enumerate()
        .map(|(idx, d)| {
            let byte_offset = d.start.0;
            let byte_length = d.end.0.saturating_sub(d.start.0);
            let mut region = json!({
                "byteOffset": byte_offset,
                "byteLength": byte_length,
                "snippet": { "text": sanitize_sarif_text(&d.excerpt) },
            });
            if let Some((sl, sc, el, ec)) = resolved_coords[idx]
                && let Some(obj) = region.as_object_mut()
            {
                obj.insert("startLine".to_owned(), json!(sl));
                obj.insert("startColumn".to_owned(), json!(sc));
                obj.insert("endLine".to_owned(), json!(el));
                obj.insert("endColumn".to_owned(), json!(ec));
            }
            let fp = compute_fingerprint(d);
            let mut message_text = sanitize_sarif_text(&d.message);
            if let Some(sug) = &d.suggestion {
                message_text.push(' ');
                message_text.push_str(&sanitize_sarif_text(sug));
            }
            json!({
                "ruleId": sanitize_sarif_text(&d.rule_id),
                "level": sarif_level(d.severity),
                "message": { "text": message_text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sanitize_sarif_uri(&d.rel_path) },
                        "region": region,
                    }
                }],
                "partialFingerprints": {
                    "srxLint/v1": fp,
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "columnKind": "unicodeCodePoints",
            "tool": {
                "driver": {
                    "name": "srx-lint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/SharbhDev/sharbh",
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });

    serde_json::to_string_pretty(&sarif).map_err(|e| LintError::EngineFailure(e.to_string()))
}

fn resolve_all_line_cols(
    diagnostics: &[SteDiagnostic],
    sources: &BTreeMap<String, &str>,
) -> Vec<Option<(u64, u64, u64, u64)>> {
    let mut out = vec![None; diagnostics.len()];
    let mut by_file: BTreeMap<&str, Vec<(usize, usize, bool)>> = BTreeMap::new();
    for (idx, d) in diagnostics.iter().enumerate() {
        let Some(src) = sources.get(&d.rel_path) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (usize::try_from(d.start.0), usize::try_from(d.end.0)) else {
            continue;
        };
        if start > end
            || end > src.len()
            || !src.is_char_boundary(start)
            || !src.is_char_boundary(end)
        {
            continue;
        }
        let entry = by_file.entry(d.rel_path.as_str()).or_default();
        entry.push((start, idx, false));
        entry.push((end, idx, true));
    }

    let mut starts: Vec<Option<(u64, u64)>> = vec![None; diagnostics.len()];
    let mut ends: Vec<Option<(u64, u64)>> = vec![None; diagnostics.len()];

    for (rel_path, mut queries) in by_file {
        let Some(src) = sources.get(rel_path) else {
            continue;
        };
        queries.sort_by_key(|&(offset, _, _)| offset);
        let mut cursor = 0usize;
        let mut line = 1u64;
        let mut col = 1u64;
        for (target, diag_idx, is_end) in queries {
            if target > cursor {
                for ch in src[cursor..target].chars() {
                    if ch == '\n' {
                        line += 1;
                        col = 1;
                    } else if ch != '\r' {
                        col += 1;
                    }
                }
                cursor = target;
            }
            if is_end {
                ends[diag_idx] = Some((line, col));
            } else {
                starts[diag_idx] = Some((line, col));
            }
        }
    }

    for idx in 0..diagnostics.len() {
        if let (Some((sl, sc)), Some((el, ec))) = (starts[idx], ends[idx]) {
            out[idx] = Some((sl, sc, el, ec));
        }
    }
    out
}

const fn sarif_level(sev: LintSeverity) -> &'static str {
    match sev {
        LintSeverity::Error => "error",
        LintSeverity::Warning => "warning",
        LintSeverity::Note => "note",
    }
}

fn compute_fingerprint(d: &SteDiagnostic) -> String {
    let mut hasher = Sha256::new();
    hasher.update(d.rule_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(d.rel_path.as_bytes());
    hasher.update([0u8]);
    hasher.update(d.start.0.to_le_bytes());
    hasher.update(d.end.0.to_le_bytes());
    hasher.update([0u8]);
    hasher.update(d.excerpt.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in digest.as_slice() {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ByteOffset;

    #[test]
    fn sarif_strips_c1_csi_osc_st_and_unicode_line_separators() {
        let diag = SteDiagnostic {
            rule_id: "STE-01".to_owned(),
            severity: LintSeverity::Error,
            rel_path: "docs\\guide\u{2028}.md".to_owned(),
            start: ByteOffset(0),
            end: ByteOffset(4),
            excerpt: "ok\u{009B}31m\u{009D}0;spoof\x07\x1b]2;hi\u{009C}\u{2029}end".to_owned(),
            message: "msg\u{009B}2Jtail".to_owned(),
            suggestion: None,
        };
        let Ok(json_text) = to_sarif_json(&[diag]) else {
            panic!("to_sarif_json failed");
        };
        assert!(json_text.contains("docs/guide.md"));
        assert!(json_text.contains("okend"));
        assert!(json_text.contains("msgtail"));
        assert!(!json_text.contains("31m"));
        assert!(!json_text.contains("spoof"));
        assert!(!json_text.contains("2J"));
    }

    #[test]
    fn sarif_crlf_column_ignores_carriage_return() {
        let src = "abc\r\ndef";
        let diag = SteDiagnostic {
            rule_id: "STE-01".to_owned(),
            severity: LintSeverity::Warning,
            rel_path: "doc.md".to_owned(),
            start: ByteOffset(0),
            end: ByteOffset(4),
            excerpt: "abc".to_owned(),
            message: "test".to_owned(),
            suggestion: None,
        };
        let mut sources = BTreeMap::new();
        sources.insert("doc.md".to_owned(), src);
        let Ok(json_text) = to_sarif_json_with_sources(&[diag], &sources) else {
            panic!("to_sarif_json_with_sources failed");
        };
        assert!(json_text.contains("\"endColumn\": 4"));
    }
}
