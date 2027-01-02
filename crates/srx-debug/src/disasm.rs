//! Disassembly formatter and secret-scrubbing ANSI debug console (`FF-056`).

#[cfg(feature = "worker")]
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::VecDeque;

/// Maximum instructions formatted by one [`DisassemblyView`] render.
pub const MAX_DISASM_INSTRUCTIONS: usize = 4_096;
/// Maximum retained entries inside [`AnsiDebugConsole`].
pub const MAX_CONSOLE_ENTRIES: usize = 2_048;
/// Maximum bytes retained per single console output line.
pub const MAX_CONSOLE_LINE_BYTES: usize = 16_384;

const REDACTION_TOKEN: &str = "[REDACTED:SRX]";

/// One decoded disassembly instruction returned from a DAP `disassemble` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisassemblyInstruction {
    pub address: u64,
    pub opcode_bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub symbol: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
    pub is_current_pc: bool,
    pub has_breakpoint: bool,
}

/// Deterministic, terminal-safe disassembly table view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisassemblyView {
    pub instructions: Vec<DisassemblyInstruction>,
}

impl DisassemblyView {
    pub fn new(mut instructions: Vec<DisassemblyInstruction>) -> Self {
        if instructions.len() > MAX_DISASM_INSTRUCTIONS {
            instructions.truncate(MAX_DISASM_INSTRUCTIONS);
        }
        Self { instructions }
    }

    /// Formats instructions into aligned, escape-stripped, secret-scrubbed plain text lines.
    pub fn format_lines(&self) -> Vec<String> {
        #[cfg(feature = "worker")]
        let matcher = LinearSecretMatcher::new();
        let scrub = |raw: &str| {
            let stripped = strip_all_escapes_and_controls(raw);
            #[cfg(feature = "worker")]
            {
                scrub_debug_secrets(&matcher, &stripped).0
            }
            #[cfg(not(feature = "worker"))]
            {
                scrub_debug_secrets_pure(&stripped).0
            }
        };
        self.instructions
            .iter()
            .take(MAX_DISASM_INSTRUCTIONS)
            .map(|ins| {
                let pc = if ins.is_current_pc { '>' } else { ' ' };
                let bp = if ins.has_breakpoint { '●' } else { ' ' };
                let mut bytes_hex = String::new();
                for (i, b) in ins.opcode_bytes.iter().take(8).enumerate() {
                    if i > 0 {
                        bytes_hex.push(' ');
                    }
                    bytes_hex.push_str(&format!("{b:02x}"));
                }
                let mnemonic = scrub(&ins.mnemonic);
                let operands = scrub(&ins.operands);
                let mut line = if operands.is_empty() {
                    format!(
                        "{pc}{bp} 0x{:016x}  {bytes_hex:<23}  {mnemonic}",
                        ins.address
                    )
                } else {
                    format!(
                        "{pc}{bp} 0x{:016x}  {bytes_hex:<23}  {mnemonic} {operands}",
                        ins.address
                    )
                };
                match (&ins.symbol, &ins.source_file, ins.source_line) {
                    (Some(sym), Some(file), Some(ln)) => {
                        let s = scrub(sym);
                        let f = scrub(file);
                        line.push_str(&format!("  ; {s} @ {f}:{ln}"));
                    }
                    (Some(sym), _, _) => {
                        let s = scrub(sym);
                        line.push_str(&format!("  ; {s}"));
                    }
                    (None, Some(file), Some(ln)) => {
                        let f = scrub(file);
                        line.push_str(&format!("  ; {f}:{ln}"));
                    }
                    _ => {}
                }
                line
            })
            .collect()
    }
}

/// Source channel of a debug console output entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleCategory {
    Stdout,
    Stderr,
    Telemetry,
    Console,
}

/// Sanitized debug console entry with safe SGR display text and plain scrubbed text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleEntry {
    pub seq: u64,
    pub category: ConsoleCategory,
    pub display_text: String,
    pub plain_text: String,
    pub redacted_secrets: u32,
    pub timestamp_ns: i64,
}

/// Bounded ANSI debug console that redacts secrets before storing or exporting to prompts.
#[derive(Debug)]
pub struct AnsiDebugConsole {
    entries: VecDeque<ConsoleEntry>,
    next_seq: u64,
    #[cfg(feature = "worker")]
    matcher: LinearSecretMatcher,
}

impl Default for AnsiDebugConsole {
    fn default() -> Self {
        Self::new()
    }
}

impl AnsiDebugConsole {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            next_seq: 1,
            #[cfg(feature = "worker")]
            matcher: LinearSecretMatcher::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &VecDeque<ConsoleEntry> {
        &self.entries
    }

    /// Strips unsafe terminal escapes, redacts secrets, and appends one bounded entry.
    pub fn push(
        &mut self,
        category: ConsoleCategory,
        raw_output: &str,
        timestamp_ns: i64,
    ) -> ConsoleEntry {
        let bounded = if raw_output.len() > MAX_CONSOLE_LINE_BYTES {
            let mut end = MAX_CONSOLE_LINE_BYTES;
            while !raw_output.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            &raw_output[..end]
        } else {
            raw_output
        };

        let sgr_only = sanitize_preserve_sgr(bounded);
        let plain_raw = strip_all_escapes_and_controls(bounded);
        #[cfg(feature = "worker")]
        let (mut display_text, disp_redacted) = scrub_debug_secrets(&self.matcher, &sgr_only);
        #[cfg(not(feature = "worker"))]
        let (mut display_text, disp_redacted) = scrub_debug_secrets_pure(&sgr_only);
        #[cfg(feature = "worker")]
        let (plain_text, plain_redacted) = scrub_debug_secrets(&self.matcher, &plain_raw);
        #[cfg(not(feature = "worker"))]
        let (plain_text, plain_redacted) = scrub_debug_secrets_pure(&plain_raw);
        // Prevent SGR escape splitting from leaking secrets (or secret tails) in `display_text`.
        if plain_redacted > disp_redacted
            || (plain_redacted > 0 && strip_all_escapes_and_controls(&display_text) != plain_text)
        {
            display_text = plain_text.clone();
        }

        let entry = ConsoleEntry {
            seq: self.next_seq,
            category,
            display_text,
            plain_text,
            redacted_secrets: disp_redacted.max(plain_redacted),
            timestamp_ns,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= MAX_CONSOLE_ENTRIES {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        entry
    }

    /// Exports the latest `max_entries` scrubbed plain-text lines for agent prompts.
    pub fn export_for_agent_prompt(&self, max_entries: usize) -> String {
        let skip = self.entries.len().saturating_sub(max_entries);
        let mut out = String::new();
        for entry in self.entries.iter().skip(skip) {
            out.push_str(&entry.plain_text);
            out.push('\n');
        }
        out
    }
}

#[cfg(feature = "worker")]
pub(crate) use srx_proto::is_invisible_format;

#[cfg(not(feature = "worker"))]
pub(crate) const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Strips OSC, DCS, APC, C1, non-SGR CSI, Bidi overrides, and control characters,
/// preserving safe SGR color sequences (`\x1b[...m`).
fn sanitize_preserve_sgr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    let mut seq = String::new();
                    let mut terminator = None;
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            terminator = Some(next);
                            break;
                        }
                        if seq.len() < 32 {
                            seq.push(next);
                        }
                    }
                    if terminator == Some('m')
                        && seq.bytes().all(|b| b.is_ascii_digit() || b == b';')
                    {
                        out.push_str("\x1b[");
                        out.push_str(&seq);
                        out.push('m');
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for next in chars.by_ref() {
                        if next == '\x07' || next == '\u{009C}' || (prev_esc && next == '\\') {
                            break;
                        }
                        prev_esc = next == '\x1b';
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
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
            let mut prev_esc = false;
            for next in chars.by_ref() {
                if next == '\x07' || next == '\u{009C}' || (prev_esc && next == '\\') {
                    break;
                }
                prev_esc = next == '\x1b';
            }
            continue;
        }
        if is_invisible_format(ch) || ('\u{0080}'..='\u{009F}').contains(&ch) {
            continue;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\n') {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Strips every ANSI escape sequence, Bidi override, and control character.
pub fn strip_all_escapes_and_controls(input: &str) -> String {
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
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for next in chars.by_ref() {
                        if next == '\x07' || next == '\u{009C}' || (prev_esc && next == '\\') {
                            break;
                        }
                        prev_esc = next == '\x1b';
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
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
            let mut prev_esc = false;
            for next in chars.by_ref() {
                if next == '\x07' || next == '\u{009C}' || (prev_esc && next == '\\') {
                    break;
                }
                prev_esc = next == '\x1b';
            }
            continue;
        }
        if is_invisible_format(ch) || ('\u{0080}'..='\u{009F}').contains(&ch) {
            continue;
        }
        if ch.is_control() {
            if matches!(ch, '\t' | '\n') {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn find_jwt_span(text: &str, from: usize) -> Option<(usize, usize)> {
    let mut cursor = from;
    while let Some(rel) = text[cursor..].find("eyJ") {
        let start = cursor + rel;
        let bytes = text.as_bytes();
        // Reject only if preceded immediately by an ASCII alphanumeric character
        // so identifier prefixes like `auth_sym_eyJ...` are still redacted.
        if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
            cursor = start + 3;
            continue;
        }
        let mut idx = start;
        let mut segs = 0usize;
        let mut valid = true;
        while segs < 3 {
            let seg_start = idx;
            while idx < bytes.len() && is_b64url_byte(bytes[idx]) {
                idx += 1;
            }
            if idx - seg_start < 4 {
                valid = false;
                break;
            }
            segs += 1;
            if segs < 3 {
                if idx < bytes.len() && bytes[idx] == b'.' {
                    idx += 1;
                } else {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            // Ensure no extra trailing dot-segment continues the token.
            if idx < bytes.len() && bytes[idx] == b'.' {
                cursor = start + 3;
                continue;
            }
            return Some((start, idx));
        }
        cursor = start + 3;
    }
    None
}

/// Redacts `LinearSecretMatcher` tokens plus case-insensitive `Bearer`/`Basic`,
/// key=value / header:value credentials, and raw `eyJ...` JWT tokens.
#[cfg(feature = "worker")]
pub fn scrub_debug_secrets(matcher: &LinearSecretMatcher, input: &str) -> (String, u32) {
    let stripped: String = input.chars().filter(|c| !is_invisible_format(*c)).collect();
    let (text, count) = matcher.redact(&stripped);
    scrub_common_secret_patterns(text, count)
}

#[cfg(not(feature = "worker"))]
const PURE_SECRET_PREFIXES: &[&str] = &[
    "SRX-RK1-",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "hf_",
    "AIzaSy",
    "xoxb-",
    "xoxp-",
    "glpat-",
    "whsec_",
    "srx_gw_",
    "srx_hub_",
    "srx_zen_",
    "srx_go_",
    "-----BEGIN ",
];

/// Pure secret scrubber for `--no-default-features` mode with zero `srx-policy` dependency.
#[cfg(not(feature = "worker"))]
pub fn scrub_debug_secrets_pure(input: &str) -> (String, u32) {
    let mut text: String = input.chars().filter(|c| !is_invisible_format(*c)).collect();
    let mut count = 0u32;
    for prefix in PURE_SECRET_PREFIXES {
        let mut matches = Vec::new();
        let mut cursor = 0usize;
        while let Some(rel) = text[cursor..].find(prefix) {
            let start = cursor + rel;
            let mut end = start + prefix.len();
            while end < text.len() {
                let b = text.as_bytes()[end];
                if b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b'\x1b')
                {
                    break;
                }
                end += 1;
            }
            if end > start + prefix.len() && &text[start..end] != REDACTION_TOKEN {
                matches.push((start, end));
            }
            cursor = end.max(start + prefix.len());
        }
        for (s, e) in matches.into_iter().rev() {
            text.replace_range(s..e, REDACTION_TOKEN);
            count = count.saturating_add(1);
        }
    }
    scrub_common_secret_patterns(text, count)
}

fn scrub_common_secret_patterns(mut text: String, mut count: u32) -> (String, u32) {
    // 1. Case-insensitive `Bearer ` and `Basic ` scheme values.
    for prefix in ["bearer ", "basic "] {
        let lower = text.to_ascii_lowercase();
        let mut matches = Vec::new();
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(prefix) {
            let start = cursor + rel + prefix.len();
            let mut val_start = start;
            while val_start < lower.len() && matches!(lower.as_bytes()[val_start], b' ' | b'\t') {
                val_start += 1;
            }
            let mut end = val_start;
            while end < lower.len() {
                let b = lower.as_bytes()[end];
                if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')') {
                    break;
                }
                end += 1;
            }
            if end > val_start && &text[val_start..end] != REDACTION_TOKEN {
                matches.push((val_start, end));
            }
            cursor = end.max(start + 1);
        }
        for (s, e) in matches.into_iter().rev() {
            text.replace_range(s..e, REDACTION_TOKEN);
            count = count.saturating_add(1);
        }
    }

    // 2. Case-insensitive key=value and header:value credential fragments.
    for key in [
        "password=",
        "passwd=",
        "cookie=",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "authorization=",
        "session=",
        "jwt=",
        "x-api-key:",
        "x-auth-token:",
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
    ] {
        let lower = text.to_ascii_lowercase();
        let is_header = key.ends_with(':');
        let mut matches = Vec::new();
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(key) {
            let mut val_start = cursor + rel + key.len();
            if is_header {
                while val_start < lower.len() && matches!(lower.as_bytes()[val_start], b' ' | b'\t')
                {
                    val_start += 1;
                }
            }
            let mut val_end = val_start;
            while val_end < lower.len() {
                let b = lower.as_bytes()[val_end];
                if b.is_ascii_whitespace() || matches!(b, b'&' | b';' | b'"' | b'\'' | b',' | b')')
                {
                    break;
                }
                val_end += 1;
            }
            if val_end > val_start && &text[val_start..val_end] != REDACTION_TOKEN {
                let scheme_already_redacted = is_header
                    && matches!(&lower[val_start..val_end], "bearer" | "basic")
                    && text[val_end..].trim_start().starts_with(REDACTION_TOKEN);
                if !scheme_already_redacted {
                    matches.push((val_start, val_end));
                }
            }
            cursor = val_end.max(val_start + 1);
        }
        for (s, e) in matches.into_iter().rev() {
            text.replace_range(s..e, REDACTION_TOKEN);
            count = count.saturating_add(1);
        }
    }

    // 3. Raw 3-segment base64url JWTs starting with `eyJ`.
    let mut jwt_matches = Vec::new();
    let mut cursor = 0usize;
    while let Some((s, e)) = find_jwt_span(&text, cursor) {
        if &text[s..e] != REDACTION_TOKEN {
            jwt_matches.push((s, e));
        }
        cursor = e;
    }
    for (s, e) in jwt_matches.into_iter().rev() {
        text.replace_range(s..e, REDACTION_TOKEN);
        count = count.saturating_add(1);
    }

    (text, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "worker")]
    #[test]
    fn scrub_blocks_unicode_tag_split_secrets_and_extra_auth_headers() {
        let matcher = LinearSecretMatcher::new();
        let tag_split = "ghp_123456\u{E0001}7890abcdefghijklmnop";
        let (clean, count) = scrub_debug_secrets(&matcher, tag_split);
        assert!(count >= 1);
        assert!(!clean.contains("ghp_123456"));

        let hdrs = "Proxy-Authorization: secret_proxy_tok Cookie: sid=abc123 apikey=raw999";
        let (clean_hdrs, hdr_count) = scrub_debug_secrets(&matcher, hdrs);
        assert!(hdr_count >= 3);
        assert!(!clean_hdrs.contains("secret_proxy_tok"));
        assert!(!clean_hdrs.contains("sid=abc123"));
        assert!(!clean_hdrs.contains("raw999"));
    }

    #[cfg(not(feature = "worker"))]
    #[test]
    fn pure_scrub_blocks_unicode_tag_split_secrets_and_extra_auth_headers() {
        let tag_split = "ghp_123456\u{E0001}7890abcdefghijklmnop";
        let (clean, count) = scrub_debug_secrets_pure(tag_split);
        assert!(count >= 1);
        assert!(!clean.contains("ghp_123456"));

        let hdrs = "Proxy-Authorization: secret_proxy_tok Cookie: sid=abc123 apikey=raw999";
        let (clean_hdrs, hdr_count) = scrub_debug_secrets_pure(hdrs);
        assert!(hdr_count >= 3);
        assert!(!clean_hdrs.contains("secret_proxy_tok"));
        assert!(!clean_hdrs.contains("sid=abc123"));
        assert!(!clean_hdrs.contains("raw999"));
    }
}
