//! Target-gated secret-matcher facade keeping `srx-kit` `wasm32`-clean without `cedar-policy`.

#[cfg(not(target_arch = "wasm32"))]
pub use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrubStatus {
    Clean,
    SecretFound { rule: &'static str },
}

#[cfg(target_arch = "wasm32")]
pub trait SecretMatcher: Send + Sync {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus;
    fn redact(&self, input: &str) -> (String, u32);
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinearSecretMatcher;

#[cfg(target_arch = "wasm32")]
const WASM_SECRET_PREFIXES: &[&[u8]] = &[
    b"AKIA",
    b"ASIA",
    b"hf_",
    b"srx_gw_",
    b"srx_hub_",
    b"srx_zen_",
    b"srx_go_",
    b"ghp_",
    b"gho_",
    b"ghs_",
    b"ghu_",
    b"ghr_",
    b"github_pat_",
    b"sk-ant-",
    b"sk-proj-",
    b"sk-",
    b"xoxb-",
    b"xoxp-",
    b"xoxa-",
    b"xoxs-",
    b"xoxr-",
    b"AIzaSy",
    b"glpat-",
    b"pypi-AgEI",
    b"whsec_",
    b"sk_live_",
    b"rk_live_",
    b"SRX-PQC-SK1:",
    b"SRX-PQC-WRAP1:",
    b"SRX-RK1-",
    b"-----BEGIN ",
];

#[cfg(target_arch = "wasm32")]
fn wasm_has_left_boundary(bytes: &[u8], start: usize, matched: &[u8]) -> bool {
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

#[cfg(target_arch = "wasm32")]
fn wasm_is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

#[cfg(target_arch = "wasm32")]
fn wasm_find_pem_end(bytes: &[u8], start: usize) -> usize {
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

#[cfg(target_arch = "wasm32")]
fn wasm_find_next_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let slice = &bytes[start..];
    for offset in 0..slice.len() {
        let rest = &slice[offset..];
        for &prefix in WASM_SECRET_PREFIXES {
            if rest.starts_with(prefix) {
                return Some((start + offset, start + offset + prefix.len()));
            }
        }
    }
    None
}

#[cfg(target_arch = "wasm32")]
impl LinearSecretMatcher {
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(target_arch = "wasm32")]
impl SecretMatcher for LinearSecretMatcher {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus {
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let Some((abs_start, abs_end)) = wasm_find_next_secret(bytes, cursor) else {
                break;
            };
            let matched = &bytes[abs_start..abs_end];
            if !wasm_has_left_boundary(bytes, abs_start, matched) {
                cursor = abs_start + 1;
                continue;
            }
            let rule = match matched {
                b"AKIA" | b"ASIA" => "aws-access-key",
                b"-----BEGIN " => "private-key",
                p if p.starts_with(b"gh") => "github-token",
                _ => "api-key",
            };
            return ScrubStatus::SecretFound { rule };
        }
        ScrubStatus::Clean
    }

    fn redact(&self, input: &str) -> (String, u32) {
        const REDACTION_TOKEN: &str = "[REDACTED:SRX]";
        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut count: u32 = 0;
        let mut cursor = 0usize;

        while cursor < bytes.len() {
            let Some((abs_start, abs_end)) = wasm_find_next_secret(bytes, cursor) else {
                out.push_str(&input[cursor..]);
                break;
            };
            let matched = &bytes[abs_start..abs_end];
            if !wasm_has_left_boundary(bytes, abs_start, matched) {
                out.push_str(&input[cursor..abs_start + 1]);
                cursor = abs_start + 1;
                continue;
            }
            out.push_str(&input[cursor..abs_start]);
            out.push_str(REDACTION_TOKEN);
            count = count.saturating_add(1);

            if matched == b"-----BEGIN " {
                cursor = wasm_find_pem_end(bytes, abs_end);
            } else {
                let mut end = abs_end;
                while end < bytes.len() && wasm_is_token_byte(bytes[end]) {
                    end += 1;
                }
                cursor = end.max(abs_end);
            }
        }
        (out, count)
    }
}

pub(crate) const fn is_bidi_or_invisible_control(ch: char) -> bool {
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
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Strips 7-bit/8-bit ANSI/C1 escape sequences, `\0`, bidi controls, invisible format chars,
/// and non-whitespace control characters before secret redaction runs.
pub(crate) fn strip_unsafe_before_redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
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
                Some(next) if (' '..='/').contains(&next) => {
                    let _ = chars.next();
                    for tail in chars.by_ref() {
                        if ('0'..='~').contains(&tail) {
                            break;
                        }
                    }
                }
                Some(next) if ('0'..='~').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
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
        if ch == '\0' || is_bidi_or_invisible_control(ch) {
            continue;
        }
        if ch.is_control() && !ch.is_whitespace() {
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod secret_compat_tests {
    use super::*;

    #[test]
    fn strips_unicode_tags_hangul_fillers_and_ansi_before_redact() {
        let raw = "ghp_\x1b[31m\u{E0001}\u{3164}1234567890abcdefghij1234567890123456\x1b[0m";
        let clean = strip_unsafe_before_redact(raw);
        assert_eq!(clean, "ghp_1234567890abcdefghij1234567890123456");
        let (redacted, count) = LinearSecretMatcher::new().redact(&clean);
        assert_eq!(count, 1);
        assert!(!redacted.contains("ghp_1234567890"));
    }
}
