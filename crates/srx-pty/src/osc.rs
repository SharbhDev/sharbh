//! Bounded `4,096`-byte OSC parser, `OSC 8` anti-spoof guard, and escape-sequence hardening.

use crate::{
    AgentState, ByteOffset, DA_DSR_REPLY_CAP_BYTES, MAX_OSC_PAYLOAD_BYTES, Osc133Mark, OscEvent,
    SeqId,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use subtle::ConstantTimeEq;

/// Checks an `OSC 8` hyperlink against scheme, Bidi, and visible-host spoofing rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Osc8Verdict {
    Allow,
    NeedsConfirmHostMismatch {
        display_host: String,
        target_host: String,
    },
    Blocked(&'static str),
}

/// Maximum byte length accepted for an `OSC 8` hyperlink URI.
const MAX_OSC8_URI_BYTES: usize = 4_096;
/// Maximum byte length accepted for an `OSC 7577` resume identifier.
const MAX_OSC7577_RESUME_ID_BYTES: usize = 256;

/// Validates an `OSC 8` hyperlink target URI and visible label.
pub fn validate_osc8_link(uri: &str, visible_label: &str) -> Osc8Verdict {
    if visible_label.len() > MAX_OSC_PAYLOAD_BYTES {
        return Osc8Verdict::Blocked("uri_too_long");
    }
    if visible_label.chars().any(char::is_control) {
        return Osc8Verdict::Blocked("unsafe_uri");
    }
    let trimmed = uri.trim();
    if trimmed.len() > MAX_OSC8_URI_BYTES {
        return Osc8Verdict::Blocked("uri_too_long");
    }
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Osc8Verdict::Blocked("unsafe_uri");
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("smb://")
        || lower.starts_with("file://\\\\")
        || lower.starts_with("file:////")
    {
        return Osc8Verdict::Blocked("forbidden_scheme");
    }
    let is_http = lower.starts_with("https://") || lower.starts_with("http://");
    let is_file = lower.starts_with("file://");
    let is_sharbh = lower.starts_with("sharbh://v1/");
    if !is_http && !is_file && !is_sharbh {
        return Osc8Verdict::Blocked("unsupported_scheme");
    }
    if let Some((_, rest)) = lower.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority.contains('@') {
            return Osc8Verdict::Blocked("unsafe_uri");
        }
        if is_file {
            if !authority.is_empty() && authority != "localhost" {
                return Osc8Verdict::Blocked("remote_file_host");
            }
            let path_part = rest
                .split_once('/')
                .map(|(_, p)| p)
                .unwrap_or("")
                .split(['?', '#'])
                .next()
                .unwrap_or("");
            if path_part.split('/').any(|seg| seg == "..")
                || path_part.contains("%2e")
                || path_part.contains("%2f")
                || path_part.contains("%5c")
                || path_part.contains("%00")
                || path_part.contains("%0d")
                || path_part.contains("%0a")
            {
                return Osc8Verdict::Blocked("unsafe_uri");
            }
        }
    }
    if is_http && extract_url_host(&lower).is_none() {
        return Osc8Verdict::Blocked("unsafe_uri");
    }
    if contains_bidi_control(uri) || contains_bidi_control(visible_label) {
        return Osc8Verdict::Blocked("bidi_control_character");
    }
    if let (Some(target_host), Some(display_host)) = (
        extract_url_host(&lower),
        extract_display_host(&visible_label.to_ascii_lowercase()),
    ) && target_host != display_host
    {
        return Osc8Verdict::NeedsConfirmHostMismatch {
            display_host,
            target_host,
        };
    }
    Osc8Verdict::Allow
}

fn contains_bidi_control(text: &str) -> bool {
    text.chars().any(crate::is_invisible_format)
}

fn sanitize_osc_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect()
}

fn extract_url_host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let is_valid_port = |p: &str| {
        (1..=5).contains(&p.len())
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|port| port > 0)
    };
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let (bracketed, trailing) = after_open.split_once(']')?;
        if !trailing.is_empty() && !trailing.strip_prefix(':').is_some_and(is_valid_port) {
            return None;
        }
        bracketed
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if !is_valid_port(port_str) {
            return None;
        }
        h
    } else {
        authority
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

fn extract_display_host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if host_port.starts_with('[') {
        let (bracketed, _) = host_port.split_once(']')?;
        bracketed.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

/// Filters hostile terminal escape sequences and caps `DA`/`DSR` replies at `4 KiB`.
#[derive(Debug)]
pub struct EscapeGuard {
    pub allow_osc52_write: bool,
    da_dsr_reply_bytes: usize,
    last_fg_pgid: u32,
}

impl Default for EscapeGuard {
    fn default() -> Self {
        Self::new(false)
    }
}

impl EscapeGuard {
    /// Creates an escape guard (`allow_osc52_write` defaults to `false` on agent panes).
    pub fn new(allow_osc52_write: bool) -> Self {
        Self {
            allow_osc52_write,
            da_dsr_reply_bytes: 0,
            last_fg_pgid: 0,
        }
    }

    /// Returns `true` when a Kitty graphics payload transmission mode is allowed (`t=d` only).
    pub fn allow_kitty_transmission(mode: char) -> bool {
        mode == 'd'
    }

    /// Blocks `OSC 52;?` reads permanently and gates writes by `allow_osc52_write` (`64 KiB` cap).
    pub fn allow_osc52(&self, payload: &str) -> bool {
        if !self.allow_osc52_write || payload.len() > 65_536 {
            return false;
        }
        if payload.contains('\x1b') || payload.contains('\x07') || payload.contains('\0') {
            return false;
        }
        let Some((target, data)) = payload.split_once(';') else {
            return false;
        };
        if !target
            .trim()
            .bytes()
            .all(|b| matches!(b, b'c' | b'p' | b'q' | b's' | b'0'..=b'7'))
        {
            return false;
        }
        if data.split(';').any(|seg| seg.trim().starts_with('?')) {
            return false;
        }
        data.trim()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    }

    /// Rejects information-leak queries (`CSI 14/16/18/19/20/21t`, `XTVERSION`, `DECRQSS`, `XTGETTCAP`, `OSC 4/10..19/52`).
    pub fn is_blocked_query(seq: &str) -> bool {
        if has_blocked_csi_t_query(seq)
            || seq.contains("\x1b[>q")
            || seq.contains("\x1b[>0q")
            || seq.contains("\u{009B}>q")
            || seq.contains("\u{009B}>0q")
            || seq.contains("P$q")
            || seq.contains("P+q")
            || seq.contains("\u{0090}$q")
            || seq.contains("\u{0090}+q")
        {
            return true;
        }
        let osc_body = seq
            .strip_prefix("\x1b]")
            .or_else(|| seq.strip_prefix('\u{009D}'))
            .or_else(|| seq.strip_prefix(']'))
            .unwrap_or(seq);
        if let Some((code, rest)) = osc_body.split_once(';') {
            let trimmed_code = code.trim();
            if matches!(
                trimmed_code,
                "4" | "10" | "11" | "12" | "13" | "14" | "15" | "16" | "17" | "18" | "19" | "52"
            ) && rest.split(';').any(|param| param.trim().starts_with('?'))
            {
                return true;
            }
        }
        false
    }

    /// Flushes the `DA`/`DSR` reply budget on `fg_pgid` transition.
    pub fn observe_fg_pgid(&mut self, pgid: u32) {
        if pgid != self.last_fg_pgid {
            self.last_fg_pgid = pgid;
            self.da_dsr_reply_bytes = 0;
        }
    }

    /// Consumes reply budget bytes and returns `false` when the `4 KiB` cap is reached.
    pub fn try_queue_da_dsr_reply(&mut self, bytes: usize) -> bool {
        if self.da_dsr_reply_bytes.saturating_add(bytes) > DA_DSR_REPLY_CAP_BYTES {
            return false;
        }
        self.da_dsr_reply_bytes += bytes;
        true
    }
}

/// Pure-Rust OSC parser enforcing `MAX_OSC_PAYLOAD_BYTES` (`4,096 B`) before UTF-8 decode.
pub struct BoundedOscParser {
    session_cookie: [u8; 16],
    hmac_key: [u8; 32],
    scrubber: LinearSecretMatcher,
    pub truncated_osc_count: u64,
    pub dropped_unauth_7577: u64,
    pub dropped_unauth_7501: u64,
}

impl BoundedOscParser {
    /// Creates a bounded parser bound to one session cookie and `OSC 7577` HMAC key.
    pub fn new(session_cookie: [u8; 16], hmac_key: [u8; 32]) -> Self {
        Self {
            session_cookie,
            hmac_key,
            scrubber: LinearSecretMatcher::new(),
            truncated_osc_count: 0,
            dropped_unauth_7577: 0,
            dropped_unauth_7501: 0,
        }
    }

    /// Parses one raw OSC payload (between `ESC ]` and `BEL`/`ST`).
    pub fn parse_osc(&mut self, raw: &[u8], seq_id: SeqId, offset: ByteOffset) -> Option<OscEvent> {
        if raw.len() > MAX_OSC_PAYLOAD_BYTES {
            self.truncated_osc_count = self.truncated_osc_count.saturating_add(1);
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        let (code, body) = text.split_once(';')?;
        match code {
            "133" | "633" => parse_osc133(body, seq_id, offset),
            "7501" => self.parse_osc7501(body, seq_id),
            "7577" => self.parse_osc7577(body, seq_id),
            "7" => parse_osc7(body, seq_id),
            "99" => Some(self.parse_osc99(body, seq_id)),
            _ => None,
        }
    }

    fn parse_osc7501(&mut self, body: &str, seq_id: SeqId) -> Option<OscEvent> {
        if self.session_cookie == [0u8; 16] {
            self.dropped_unauth_7501 = self.dropped_unauth_7501.saturating_add(1);
            return None;
        }
        let mut parts = body.splitn(3, ';');
        let cookie_hex = parts.next()?;
        let state_str = parts.next()?;
        let detail = parts.next().map(|d| {
            let cleaned = sanitize_osc_text(d);
            self.scrubber.redact(&truncate_utf8(&cleaned, 512)).0
        });

        let cookie_bytes = decode_hex_16(cookie_hex)?;
        if !bool::from(cookie_bytes.ct_eq(&self.session_cookie)) {
            self.dropped_unauth_7501 = self.dropped_unauth_7501.saturating_add(1);
            return None;
        }
        let state = match state_str {
            "idle" => AgentState::Idle,
            "running" => AgentState::Running,
            "waiting_approval" => AgentState::WaitingApproval,
            "waiting_input" => AgentState::WaitingInput,
            "blocked" => AgentState::Blocked,
            "completed" => AgentState::Completed,
            "failed" => AgentState::Failed,
            _ => return None,
        };
        Some(OscEvent::Status7501 {
            seq_id,
            state,
            detail,
        })
    }

    fn parse_osc7577(&mut self, body: &str, seq_id: SeqId) -> Option<OscEvent> {
        if self.hmac_key == [0u8; 32] {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        let (resume_id, mac_hex) = body.split_once(';')?;
        if resume_id.is_empty()
            || resume_id.len() > MAX_OSC7577_RESUME_ID_BYTES
            || resume_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
        {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        let provided = decode_hex_32(mac_hex)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.hmac_key).ok()?;
        mac.update(resume_id.as_bytes());
        let expected = mac.finalize().into_bytes();
        let verified = bool::from(expected.as_slice().ct_eq(&provided));
        if !verified {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        Some(OscEvent::Resume7577 {
            seq_id,
            token_verified: true,
            resume_id: resume_id.to_owned(),
        })
    }

    fn parse_osc99(&self, body: &str, seq_id: SeqId) -> OscEvent {
        let (raw_title, raw_body) = body.split_once(':').unwrap_or(("Sharbh", body));
        let clean_title = sanitize_osc_text(raw_title);
        let clean_body_raw = sanitize_osc_text(raw_body);
        let (title, _) = self.scrubber.redact(&truncate_utf8(&clean_title, 128));
        let (clean_body, _) = self.scrubber.redact(&truncate_utf8(&clean_body_raw, 512));
        OscEvent::Notification99 {
            seq_id,
            title,
            body: clean_body,
        }
    }

    /// Extracts all OSC payloads from an arbitrary byte stream, counting overflows.
    ///
    /// An OSC ends at `BEL`, `ST`, `CAN`, `SUB`, or a bare `ESC`, as the `vte` engine does.
    /// A `CAN`, `SUB`, or bare `ESC` stays in the stream, so the scan continues at that byte.
    pub fn scan_stream(
        &mut self,
        input: &[u8],
        seq_id: SeqId,
        base_offset: ByteOffset,
    ) -> Vec<OscEvent> {
        let mut events = Vec::new();
        let mut i = 0;
        while i + 1 < input.len() {
            let is_osc_intro = (input[i] == 0x1B && input[i + 1] == b']')
                || (input[i] == 0xC2 && input[i + 1] == 0x9D);
            if is_osc_intro {
                let start = i + 2;
                let mut end = start;
                let mut next = input.len();
                let mut terminated = false;
                while end < input.len() {
                    if input[end] == 0x07 {
                        next = end + 1;
                        terminated = true;
                        break;
                    }
                    if end + 1 < input.len()
                        && ((input[end] == 0x1B && input[end + 1] == b'\\')
                            || (input[end] == 0xC2 && input[end + 1] == 0x9C))
                    {
                        next = end + 2;
                        terminated = true;
                        break;
                    }
                    if input[end] == 0x18 || input[end] == 0x1A || input[end] == 0x1B {
                        next = end;
                        terminated = true;
                        break;
                    }
                    end += 1;
                }
                if terminated {
                    let payload = &input[start..end];
                    if let Some(ev) =
                        self.parse_osc(payload, seq_id, ByteOffset(base_offset.0 + i as u64))
                    {
                        events.push(ev);
                    }
                } else if input.len().saturating_sub(start) > MAX_OSC_PAYLOAD_BYTES {
                    self.truncated_osc_count = self.truncated_osc_count.saturating_add(1);
                }
                i = next;
                continue;
            }
            i += 1;
        }
        events
    }
}

/// Finds the first `CSI` introducer, either 7-bit `ESC [` or C1 `U+009B`.
fn find_csi_introducer(seq: &str) -> Option<usize> {
    match (seq.find("\x1b["), seq.find('\u{009B}')) {
        (Some(esc), Some(c1)) => Some(esc.min(c1)),
        (esc, c1) => esc.or(c1),
    }
}

/// Scans every `CSI` in order and reports a blocked `14/16/18/19/20/21 t` window query.
fn has_blocked_csi_t_query(seq: &str) -> bool {
    let mut rest = seq;
    while let Some(idx) = find_csi_introducer(rest) {
        let prefix_len = if rest[idx..].starts_with("\x1b[") {
            2
        } else {
            '\u{009B}'.len_utf8()
        };
        let after = &rest[idx + prefix_len..];
        let param_len = after
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b';')
            .count();
        if param_len > 0 && after.as_bytes().get(param_len) == Some(&b't') {
            let first = after[..param_len].split(';').next().unwrap_or("");
            if matches!(first, "14" | "16" | "18" | "19" | "20" | "21") {
                return true;
            }
        }
        rest = &after[param_len..];
    }
    false
}

fn parse_osc133(body: &str, seq_id: SeqId, command_offset: ByteOffset) -> Option<OscEvent> {
    let mark = match body.as_bytes().first()? {
        b'A' => Osc133Mark::PromptStart,
        b'B' => Osc133Mark::CommandStart,
        b'C' => Osc133Mark::CommandExecuted,
        b'D' => {
            let exit_code = body
                .strip_prefix("D;")
                .and_then(|s| s.split(';').next())
                .and_then(|s| s.parse::<i32>().ok());
            Osc133Mark::CommandFinished { exit_code }
        }
        _ => return None,
    };
    Some(OscEvent::Prompt133 {
        seq_id,
        mark,
        command_offset,
    })
}

fn parse_osc7(body: &str, seq_id: SeqId) -> Option<OscEvent> {
    if body.is_empty()
        || body.len() > 1024
        || body.chars().any(char::is_control)
        || contains_bidi_control(body)
        || body.contains('\\')
    {
        return None;
    }
    let path_valid = if body
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("file://"))
    {
        let rest = &body[7..];
        if let Some(slash_idx) = rest.find('/') {
            let authority = &rest[..slash_idx];
            let path_part = &rest[slash_idx..];
            let path_only = path_part.split(['?', '#']).next().unwrap_or(path_part);
            let path_lower = path_only.to_ascii_lowercase();
            (authority.is_empty() || authority.eq_ignore_ascii_case("localhost"))
                && !path_only.split('/').any(|s| s == "..")
                && !path_lower.contains("%2e")
                && !path_lower.contains("%2f")
                && !path_lower.contains("%5c")
                && !path_lower.contains("%00")
                && !path_lower.contains("%0d")
                && !path_lower.contains("%0a")
        } else {
            false
        }
    } else {
        body.starts_with('/') && !body.split('/').any(|s| s == "..")
    };
    if !path_valid {
        return None;
    }
    Some(OscEvent::WorkingDir7 {
        seq_id,
        path: body.to_owned(),
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let b = hex.as_bytes();
    for i in 0..16 {
        out[i] = (hex_nibble(b[i * 2])? << 4) | hex_nibble(b[i * 2 + 1])?;
    }
    Some(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        out[i] = (hex_nibble(b[i * 2])? << 4) | hex_nibble(b[i * 2 + 1])?;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod osc_hardening_tests {
    use super::*;

    #[test]
    fn osc8_and_osc7_block_encoded_slashes_crlf_and_malformed_brackets() {
        assert_eq!(
            validate_osc8_link("file:///work/..%2fetc/passwd", "open"),
            Osc8Verdict::Blocked("unsafe_uri")
        );
        assert_eq!(
            validate_osc8_link("file:///work/a%0d%0ab", "open"),
            Osc8Verdict::Blocked("unsafe_uri")
        );
        assert_eq!(
            validate_osc8_link("https://[::1]evil/path", "open"),
            Osc8Verdict::Blocked("unsafe_uri")
        );
        assert_eq!(
            validate_osc8_link("https://example.com:0/path", "open"),
            Osc8Verdict::Blocked("unsafe_uri")
        );
        assert_eq!(
            validate_osc8_link("https://[::1]:8443/path", "open"),
            Osc8Verdict::Allow
        );
        assert!(parse_osc7("file:///tmp/dir%0d%0a", SeqId(1)).is_none());
        assert!(parse_osc7("file:///tmp/clean", SeqId(1)).is_some());
    }
}
