//! Streaming sliding-window secret scrubber wrapping `srx_policy::LinearSecretMatcher`.

use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use zeroize::Zeroizing;

const OVERLAP_BYTES: usize = 256;

/// Scans and redacts plaintext, URL, hex, base64, and JSON-unicode secrets across chunk splits.
pub struct StreamingSecretScrubber {
    matcher: LinearSecretMatcher,
    tail: Zeroizing<Vec<u8>>,
}

impl Default for StreamingSecretScrubber {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSecretScrubber {
    /// Creates a new streaming secret scrubber with an empty overlap window.
    pub fn new() -> Self {
        Self {
            matcher: LinearSecretMatcher::new(),
            tail: Zeroizing::new(Vec::new()),
        }
    }

    /// Scans one byte chunk combined with the trailing window from the previous chunk.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> ScrubStatus {
        let mut combined = Zeroizing::new(Vec::with_capacity(self.tail.len() + chunk.len()));
        combined.extend_from_slice(&self.tail);
        combined.extend_from_slice(chunk);

        let mut total_matches = 0u32;
        if let ScrubStatus::SecretFound { match_count } = self.matcher.scan(&combined) {
            total_matches = total_matches.saturating_add(match_count);
        }

        let text = Zeroizing::new(String::from_utf8_lossy(&combined).into_owned());
        for decoded in decode_variants(&text) {
            if let ScrubStatus::SecretFound { match_count } = self.matcher.scan(decoded.as_bytes())
            {
                total_matches = total_matches.saturating_add(match_count);
            }
        }

        let keep = combined.len().min(OVERLAP_BYTES);
        self.tail.clear();
        self.tail
            .extend_from_slice(&combined[combined.len() - keep..]);

        if total_matches > 0 {
            ScrubStatus::SecretFound {
                match_count: total_matches,
            }
        } else {
            ScrubStatus::Clean
        }
    }

    /// Redacts plaintext matches from a UTF-8 string.
    pub fn redact(&self, input: &str) -> (String, u32) {
        self.matcher.redact(input)
    }
}

fn is_scrubber_invisible(c: char) -> bool {
    crate::broker::is_bidi_or_invisible_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn skip_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&nc) = chars.peek() {
        if ('0'..='?').contains(&nc) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    while let Some(&nc) = chars.peek() {
        if (' '..='/').contains(&nc) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    if let Some(&nc) = chars.peek()
        && ('@'..='~').contains(&nc)
    {
        let _ = chars.next();
    }
}

fn skip_st_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(nc) = chars.next() {
        if (allow_bel && nc == '\x07') || nc == '\u{009C}' {
            break;
        }
        if nc == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn strip_ansi_and_invisible(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_sequence(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, true);
                }
                Some('P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, false);
                }
                Some(' '..='/') => {
                    while let Some(&nc) = chars.peek() {
                        if (' '..='/').contains(&nc) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&nc) = chars.peek()
                        && ('0'..='~').contains(&nc)
                    {
                        let _ = chars.next();
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            skip_csi_sequence(&mut chars);
            continue;
        }
        if c == '\u{009D}' {
            skip_st_sequence(&mut chars, true);
            continue;
        }
        if matches!(c, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_st_sequence(&mut chars, false);
            continue;
        }
        if is_scrubber_invisible(c) {
            continue;
        }
        out.push(c);
    }
    out
}

fn decode_variants(input: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    if input.chars().any(|c| {
        c == '\x1b'
            || matches!(
                c,
                '\u{0090}' | '\u{0098}' | '\u{009B}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
            )
            || is_scrubber_invisible(c)
    }) {
        out.push(strip_ansi_and_invisible(input));
    }
    if input.contains('%') {
        let first = Zeroizing::new(decode_url_percent(input));
        if first.contains('%') && first.as_str() != input {
            let second = Zeroizing::new(decode_url_percent(&first));
            out.push(second);
        }
        out.push(first);
    }
    if input.contains("\\u00") {
        out.push(Zeroizing::new(decode_json_unicode(input)));
    }
    if let Some(hex_decoded) = try_decode_hex_runs(input) {
        out.push(Zeroizing::new(hex_decoded));
    }
    for b64 in try_decode_base64_tokens(input) {
        out.push(Zeroizing::new(b64));
    }
    out
}

fn decode_url_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_json_unicode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 < bytes.len()
            && &bytes[i..i + 4] == b"\\u00"
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 4]), hex_val(bytes[i + 5]))
        {
            out.push((hi << 4) | lo);
            i += 6;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn try_decode_hex_runs(input: &str) -> Option<String> {
    let mut found = false;
    let mut out = Vec::new();
    for token in input.split(|c: char| !c.is_ascii_hexdigit()) {
        if token.len() >= 16 && token.len() % 2 == 0 {
            let mut buf = Vec::with_capacity(token.len() / 2);
            let b = token.as_bytes();
            let mut i = 0;
            while i + 1 < b.len() {
                if let (Some(hi), Some(lo)) = (hex_val(b[i]), hex_val(b[i + 1])) {
                    buf.push((hi << 4) | lo);
                }
                i += 2;
            }
            if let Ok(s) = std::str::from_utf8(&buf) {
                found = true;
                out.push(s.to_owned());
            }
        }
    }
    if found { Some(out.join(" ")) } else { None }
}

fn try_decode_base64_tokens(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    for token in input
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')))
    {
        if token.len() >= 16
            && let Some(decoded) = decode_base64(token)
            && let Ok(text) = String::from_utf8(decoded)
        {
            results.push(text);
        }
    }
    results
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim_end_matches('=');
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut buf = 0u32;
    let mut bits = 0u8;
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for byte in clean.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubber_detects_secrets_obfuscated_by_c1_csi_nf_unclosed_csi_and_vs() {
        let suffix = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        let samples = [
            format!("ghp_\u{009B}31m{suffix}"),
            format!("ghp_\x1b(B{suffix}"),
            format!("\x1b[31\nghp_{suffix}"),
            format!("ghp_\u{FE0F}{suffix}"),
        ];
        for sample in samples {
            let mut scrubber = StreamingSecretScrubber::new();
            assert!(
                matches!(
                    scrubber.push_chunk(sample.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ),
                "expected SecretFound for obfuscated sample {sample:?}"
            );
        }
    }

    #[test]
    fn detects_ansi_split_invisible_split_and_double_url_encoded_secrets() {
        let mut ansi_scrubber = StreamingSecretScrubber::new();
        let status = ansi_scrubber.push_chunk(b"token=ghp_\x1b[31m1234567890abcdefghijklmnop");
        assert!(matches!(status, ScrubStatus::SecretFound { .. }));

        let mut inv_scrubber = StreamingSecretScrubber::new();
        let status = inv_scrubber
            .push_chunk("token=ghp_\u{200B}\u{E0041}1234567890abcdefghijklmnop".as_bytes());
        assert!(matches!(status, ScrubStatus::SecretFound { .. }));

        let mut url_scrubber = StreamingSecretScrubber::new();
        let status = url_scrubber.push_chunk(b"token=%2567%2568%2570_1234567890abcdefghijklmnop");
        assert!(matches!(status, ScrubStatus::SecretFound { .. }));
    }
}
