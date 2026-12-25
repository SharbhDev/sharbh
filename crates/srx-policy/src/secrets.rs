//! Linear-time secret scanner and redactor (`K-INV-12`).

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// Opaque 32-byte secret material zeroized on drop and compared in constant time (`ADR-0010`).
#[derive(ZeroizeOnDrop)]
pub struct PolicySecretBytes([u8; 32]);

impl PolicySecretBytes {
    /// Constructs an opaque secret wrapper from 32 raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Compares secret bytes in constant time.
    pub fn ct_eq(&self, other: &[u8; 32]) -> bool {
        bool::from(self.0.ct_eq(other))
    }
}

impl std::fmt::Debug for PolicySecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PolicySecretBytes([REDACTED])")
    }
}

/// Result of a secret scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScrubStatus {
    Clean,
    SecretFound { match_count: u32 },
}

/// Linear-time secret scanner and redactor contract.
pub trait SecretMatcher: Send + Sync {
    /// Scans `bytes` for known secret prefixes or private key headers.
    fn scan(&self, bytes: &[u8]) -> ScrubStatus;
    /// Replaces detected secret tokens in `input` with `[REDACTED:SRX]`.
    fn redact(&self, input: &str) -> (String, u32);
}

const SECRET_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "hf_",
    "srx_gw_",
    "srx_hub_",
    "srx_zen_",
    "srx_go_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "xoxr-",
    "AIzaSy",
    "glpat-",
    "pypi-AgEI",
    "whsec_",
    "sk_live_",
    "rk_live_",
    "SRX-PQC-SK1:",
    "SRX-PQC-WRAP1:",
    "SRX-RK1-",
    "-----BEGIN ",
    "Bearer ",
    "bearer ",
    "BEARER ",
];

const REDACTION_TOKEN: &str = "[REDACTED:SRX]";

/// `aho-corasick` DFA implementation of [`SecretMatcher`].
#[derive(Debug)]
pub struct LinearSecretMatcher {
    automaton: AhoCorasick,
}

impl Default for LinearSecretMatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LinearSecretMatcher {
    /// Builds the linear-time secret matcher from the built-in prefix table.
    pub fn new() -> Self {
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(SECRET_PREFIXES)
            .unwrap_or_else(|e| panic!("static secret prefix table must compile: {e}"));
        Self { automaton }
    }

    fn scan_raw(&self, bytes: &[u8]) -> ScrubStatus {
        let mut count: u32 = 0;
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let Some(m) = self.automaton.find(&bytes[cursor..]) else {
                break;
            };
            let abs_start = cursor + m.start();
            let abs_end = cursor + m.end();
            let matched = &bytes[abs_start..abs_end];
            if !has_left_boundary(bytes, abs_start, matched) {
                cursor = abs_start + 1;
                continue;
            }
            if is_bearer_prefix(matched) {
                let Some(end) = find_bearer_token_end(bytes, abs_end) else {
                    cursor = abs_start + 1;
                    continue;
                };
                count = count.saturating_add(1);
                cursor = end;
                continue;
            }
            count = count.saturating_add(1);
            if matched == b"-----BEGIN " {
                cursor = find_pem_end(bytes, abs_end);
            } else {
                let mut end = abs_end;
                while end < bytes.len() && is_token_byte(bytes[end]) {
                    end += 1;
                }
                cursor = end.max(abs_end);
            }
        }
        if count == 0 {
            ScrubStatus::Clean
        } else {
            ScrubStatus::SecretFound { match_count: count }
        }
    }

    fn redact_raw(&self, input: &str) -> (String, u32) {
        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut count: u32 = 0;
        let mut cursor = 0usize;

        while cursor < bytes.len() {
            let Some(m) = self.automaton.find(&bytes[cursor..]) else {
                out.push_str(&input[cursor..]);
                break;
            };
            let abs_start = cursor + m.start();
            let abs_end = cursor + m.end();
            let matched = &bytes[abs_start..abs_end];
            if !has_left_boundary(bytes, abs_start, matched) {
                out.push_str(&input[cursor..abs_start + 1]);
                cursor = abs_start + 1;
                continue;
            }
            if is_bearer_prefix(matched) {
                let Some(end) = find_bearer_token_end(bytes, abs_end) else {
                    out.push_str(&input[cursor..abs_start + 1]);
                    cursor = abs_start + 1;
                    continue;
                };
                out.push_str(&input[cursor..abs_start]);
                out.push_str(REDACTION_TOKEN);
                count = count.saturating_add(1);
                cursor = end;
                continue;
            }
            out.push_str(&input[cursor..abs_start]);
            out.push_str(REDACTION_TOKEN);
            count = count.saturating_add(1);

            if matched == b"-----BEGIN " {
                cursor = find_pem_end(bytes, abs_end);
            } else {
                let mut end = abs_end;
                while end < bytes.len() && is_token_byte(bytes[end]) {
                    end += 1;
                }
                cursor = end.max(abs_end);
            }
        }

        (out, count)
    }
}

fn has_left_boundary(bytes: &[u8], start: usize, matched: &[u8]) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if matched == b"hf_" {
        return !prev.is_ascii_alphanumeric() && prev != b'_';
    }
    match matched.first() {
        Some(first) if first.is_ascii_alphanumeric() => !prev.is_ascii_alphanumeric(),
        _ => true,
    }
}

fn is_bearer_prefix(matched: &[u8]) -> bool {
    matches!(matched, b"Bearer " | b"bearer " | b"BEARER ")
}

fn find_bearer_token_end(bytes: &[u8], after_prefix: usize) -> Option<usize> {
    let mut start = after_prefix;
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    let mut end = start;
    while end < bytes.len() && is_token_byte(bytes[end]) {
        end += 1;
    }
    (end > start).then_some(end)
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn find_pem_end(bytes: &[u8], start: usize) -> usize {
    const MARKER: &[u8] = b"-----END ";
    if let Some(rel) = bytes[start..]
        .windows(MARKER.len())
        .position(|w| w == MARKER)
    {
        let after = start + rel + MARKER.len();
        if let Some(tail) = bytes[after..].windows(5).position(|w| w == b"-----") {
            return after + tail + 5;
        }
    }
    bytes.len()
}

fn strip_ansi_and_invisibles(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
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
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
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
            _ => {
                if !crate::is_invisible_format(ch) {
                    out.push(ch);
                }
            }
        }
    }
    out
}

fn has_ansi_or_invisible(text: &str) -> bool {
    text.bytes().any(|b| b == 0x1b)
        || text.chars().any(|c| {
            crate::is_invisible_format(c)
                || matches!(
                    c,
                    '\u{0090}' | '\u{0098}' | '\u{009B}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
                )
        })
}

impl SecretMatcher for LinearSecretMatcher {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus {
        let raw = self.scan_raw(bytes);
        if bytes.iter().any(|&b| b == 0x1b || b >= 0x80) {
            let text = String::from_utf8_lossy(bytes);
            if has_ansi_or_invisible(&text) {
                let clean = strip_ansi_and_invisibles(&text);
                let stripped = self.scan_raw(clean.as_bytes());
                return match (raw, stripped) {
                    (
                        ScrubStatus::SecretFound { match_count: a },
                        ScrubStatus::SecretFound { match_count: b },
                    ) => ScrubStatus::SecretFound {
                        match_count: a.max(b),
                    },
                    (ScrubStatus::SecretFound { match_count }, ScrubStatus::Clean)
                    | (ScrubStatus::Clean, ScrubStatus::SecretFound { match_count }) => {
                        ScrubStatus::SecretFound { match_count }
                    }
                    (ScrubStatus::Clean, ScrubStatus::Clean) => ScrubStatus::Clean,
                };
            }
        }
        raw
    }

    fn redact(&self, input: &str) -> (String, u32) {
        if !has_ansi_or_invisible(input) {
            return self.redact_raw(input);
        }
        let (raw_out, raw_count) = self.redact_raw(input);
        let stripped = strip_ansi_and_invisibles(input);
        let (stripped_out, stripped_count) = self.redact_raw(&stripped);
        let raw_out_stripped = strip_ansi_and_invisibles(&raw_out);
        if stripped_count > raw_count || (stripped_count > 0 && raw_out_stripped != stripped_out) {
            (stripped_out, stripped_count)
        } else {
            (raw_out, raw_count)
        }
    }
}

/// Maximum recursion depth allowed by [`redact_json_with`].
pub const MAX_JSON_REDACT_DEPTH: usize = 128;

/// Recursively scrubs both object keys and string leaves inside a JSON value using `scrub`,
/// capping recursion at [`MAX_JSON_REDACT_DEPTH`].
pub fn redact_json_with<F>(val: &serde_json::Value, scrub: &mut F) -> (serde_json::Value, u32)
where
    F: FnMut(&str) -> (String, u32),
{
    redact_json_with_depth(val, scrub, 0)
}

fn redact_json_with_depth<F>(
    val: &serde_json::Value,
    scrub: &mut F,
    depth: usize,
) -> (serde_json::Value, u32)
where
    F: FnMut(&str) -> (String, u32),
{
    if depth >= MAX_JSON_REDACT_DEPTH {
        return (
            serde_json::Value::String("[REDACTED:MAX_DEPTH]".to_owned()),
            1,
        );
    }
    match val {
        serde_json::Value::String(s) => {
            let (out, hits) = scrub(s);
            (serde_json::Value::String(out), hits)
        }
        serde_json::Value::Array(items) => {
            let mut total = 0u32;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (clean, hits) = redact_json_with_depth(item, scrub, depth + 1);
                total = total.saturating_add(hits);
                out.push(clean);
            }
            (serde_json::Value::Array(out), total)
        }
        serde_json::Value::Object(map) => {
            let mut total = 0u32;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let (clean_key, k_hits) = scrub(k);
                let (clean_val, v_hits) = redact_json_with_depth(v, scrub, depth + 1);
                total = total.saturating_add(k_hits).saturating_add(v_hits);
                out.insert(clean_key, clean_val);
            }
            (serde_json::Value::Object(out), total)
        }
        other => (other.clone(), 0),
    }
}

/// Recursively redacts both object keys and string leaves using `matcher` (`K-INV-12`).
pub fn redact_json_value(
    matcher: &dyn SecretMatcher,
    val: &serde_json::Value,
) -> (serde_json::Value, u32) {
    redact_json_with(val, &mut |s| matcher.redact(s))
}

/// Redacts object keys and string leaves in place, returning the total replacement count.
pub fn redact_json_leaves_in_place(
    matcher: &dyn SecretMatcher,
    val: &mut serde_json::Value,
) -> u32 {
    let (clean, hits) = redact_json_value(matcher, val);
    *val = clean;
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_platform_and_hf_prefixes() {
        let matcher = LinearSecretMatcher::new();
        for token in [
            "hf_abc123def456",
            "srx_gw_secret_01",
            "srx_hub_secret_02",
            "srx_zen_secret_03",
            "srx_go_secret_04",
        ] {
            let line = format!("Authorization: Bearer {token}");
            assert_eq!(
                matcher.scan(line.as_bytes()),
                ScrubStatus::SecretFound { match_count: 1 },
                "expected secret match for {token}"
            );
            let (redacted, count) = matcher.redact(&line);
            assert_eq!(count, 1);
            assert!(!redacted.contains(token));
            assert!(redacted.contains(REDACTION_TOKEN));
        }

        for benign in ["my_hf_notes", "cargo_build_flag", "sharbh_gateway_mode"] {
            assert_eq!(matcher.scan(benign.as_bytes()), ScrubStatus::Clean);
        }
    }

    #[test]
    fn redacts_json_keys_and_nested_string_values() {
        let matcher = LinearSecretMatcher::new();
        let mut val = serde_json::json!({
            "ghp_1234567890abcdef1234": "ok",
            "nested": [1, true, null, { "tok": "hf_secretvalue999" }]
        });
        let hits = redact_json_leaves_in_place(&matcher, &mut val);
        assert_eq!(hits, 2);
        let text = val.to_string();
        assert!(!text.contains("ghp_1234567890abcdef1234"));
        assert!(!text.contains("hf_secretvalue999"));
        assert!(text.contains(REDACTION_TOKEN));
        assert_eq!(val["nested"][0], serde_json::json!(1));
        assert_eq!(val["nested"][1], serde_json::json!(true));
        assert_eq!(val["nested"][2], serde_json::Value::Null);
    }

    #[test]
    fn redacts_bearer_jwt_and_key_value_secrets() {
        let matcher = LinearSecretMatcher::new();
        let line = "Authorization: Bearer super-secret-jwt token=sk-secret999";
        let (redacted, count) = matcher.redact(line);
        assert_eq!(count, 2);
        assert!(!redacted.contains("super-secret-jwt"));
        assert!(!redacted.contains("sk-secret999"));
        assert!(redacted.contains(REDACTION_TOKEN));

        assert_eq!(matcher.scan(b"Bearer   "), ScrubStatus::Clean);
    }

    #[test]
    fn redact_json_enforces_max_depth() {
        let matcher = LinearSecretMatcher::new();
        let mut deep = serde_json::json!("leaf");
        for _ in 0..140 {
            let mut map = serde_json::Map::new();
            map.insert("n".to_owned(), deep);
            deep = serde_json::Value::Object(map);
        }
        let (clean, hits) = redact_json_value(&matcher, &deep);
        assert_eq!(hits, 1);
        assert!(clean.to_string().contains("[REDACTED:MAX_DEPTH]"));
    }

    #[test]
    fn catches_ansi_split_and_invalid_utf8_prefixed_obfuscated_secrets() {
        let matcher = LinearSecretMatcher::new();
        let ansi_split = "tok ghp_\x1b[31m1234567890abcdefghij1234567890123456\x1b[0m";
        assert_eq!(
            matcher.scan(ansi_split.as_bytes()),
            ScrubStatus::SecretFound { match_count: 1 }
        );
        let (redacted, count) = matcher.redact(ansi_split);
        assert_eq!(count, 1);
        assert!(!redacted.contains("ghp_1234567890"));
        assert!(redacted.contains(REDACTION_TOKEN));

        // Invalid UTF-8 prefix must not disable invisible-char obfuscation scanning.
        let mut invalid_utf8 = vec![0xFFu8];
        invalid_utf8
            .extend_from_slice("ghp_\u{200B}1234567890abcdefghij1234567890123456".as_bytes());
        assert_eq!(
            matcher.scan(&invalid_utf8),
            ScrubStatus::SecretFound { match_count: 1 }
        );

        // Benign ANSI styling without hidden secrets is preserved verbatim.
        let benign_ansi = "\x1b[32mbuild passed\x1b[0m";
        assert_eq!(matcher.scan(benign_ansi.as_bytes()), ScrubStatus::Clean);
        let (kept, zero) = matcher.redact(benign_ansi);
        assert_eq!(zero, 0);
        assert_eq!(kept, benign_ansi);
    }
}
