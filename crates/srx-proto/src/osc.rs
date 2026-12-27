//! Bounded OSC sequence parser (`133`, `7501`, `7577`, and `INV-SURF-24` `OSC 8`).

use crate::ProtoError;
use alloc::format;
use alloc::string::{String, ToString};

/// Hard byte cap for a single OSC control sequence body (`DEF-001` / `INV-SURF-24`).
pub const MAX_OSC_BYTES: usize = 4 * 1024;

/// `OSC 133` semantic shell integration marker kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Osc133Marker {
    PromptStart,
    PromptEnd,
    CommandStart,
    CommandEnd { exit_code: Option<i32> },
}

/// `OSC 7501` agent lifecycle state emitted into terminal status bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Osc7501State {
    Working,
    Idle,
    NeedsApproval,
    Blocked,
}

/// Decoded bounded OSC event produced by [`parse_osc_sequence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OscEvent {
    Shell133(Osc133Marker),
    Agent7501 {
        state: Osc7501State,
        tag: Option<String>,
    },
    Meta7577 {
        key: String,
        value: String,
    },
    Hyperlink8 {
        id: Option<String>,
        uri: String,
        has_bidi_controls: bool,
    },
}

/// Parses one complete OSC sequence (`ESC ] ... BEL` or `ESC ] ... ESC \`).
///
/// Rejects sequences exceeding [`MAX_OSC_BYTES`], malformed terminators, invalid UTF-8,
/// disallowed `OSC 8` schemes, UNC `file://\\` links, and Bidi override controls per
/// `INV-SURF-24`.
pub fn parse_osc_sequence(input: &[u8]) -> Result<OscEvent, ProtoError> {
    if input.len() > MAX_OSC_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: input.len(),
            cap: MAX_OSC_BYTES,
        });
    }
    if input.len() < 3 || input[0] != 0x1b || input[1] != b']' {
        return Err(ProtoError::Codec("missing OSC introducer".into()));
    }
    let body_bytes = if input.ends_with(&[0x07]) {
        &input[2..input.len() - 1]
    } else if input.ends_with(&[0x1b, b'\\']) && input.len() >= 4 {
        &input[2..input.len() - 2]
    } else {
        return Err(ProtoError::Codec("missing OSC terminator".into()));
    };

    let body = core::str::from_utf8(body_bytes)
        .map_err(|_| ProtoError::Codec("OSC sequence is not valid UTF-8".into()))?;
    let (code_str, payload) = body
        .split_once(';')
        .ok_or_else(|| ProtoError::Codec("OSC sequence missing ';' separator".into()))?;

    match code_str {
        "133" => parse_osc_133(payload),
        "7501" => parse_osc_7501(payload),
        "7577" => parse_osc_7577(payload),
        "8" => parse_osc_8(payload),
        other => Err(ProtoError::Codec(format!("unsupported OSC code: {other}"))),
    }
}

/// Returns `true` when any scalar is a canonical bidi override or isolate control (`ADR-0034`).
fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(crate::unicode::is_bidi_override)
}

fn has_control_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_ascii_control() || ('\u{0080}'..='\u{009F}').contains(&c))
}

fn parse_osc_133(payload: &str) -> Result<OscEvent, ProtoError> {
    if has_control_char(payload) || contains_bidi_control(payload) {
        return Err(ProtoError::Codec("control byte in OSC 133 payload".into()));
    }
    let mut parts = payload.split(';');
    let kind = parts
        .next()
        .ok_or_else(|| ProtoError::Codec("empty OSC 133 payload".into()))?;
    let marker = match kind {
        "A" => Osc133Marker::PromptStart,
        "B" => Osc133Marker::PromptEnd,
        "C" => Osc133Marker::CommandStart,
        "D" => {
            let exit_code = match parts.next() {
                None | Some("") => None,
                Some(raw) => {
                    let parsed = raw
                        .parse::<i32>()
                        .map_err(|_| ProtoError::Codec("invalid OSC 133 exit code".into()))?;
                    Some(parsed)
                }
            };
            Osc133Marker::CommandEnd { exit_code }
        }
        _ => return Err(ProtoError::Codec("unknown OSC 133 marker".into())),
    };
    Ok(OscEvent::Shell133(marker))
}

fn parse_osc_7501(payload: &str) -> Result<OscEvent, ProtoError> {
    if has_control_char(payload) || contains_bidi_control(payload) {
        return Err(ProtoError::Codec(
            "disallowed control char in OSC 7501".into(),
        ));
    }
    let (state_raw, tag) = match payload.split_once(';') {
        Some((s, t)) => {
            if t.len() > 128 {
                return Err(ProtoError::FrameTooLarge {
                    len: t.len(),
                    cap: 128,
                });
            }
            (s, Some(t.to_string()))
        }
        None => (payload, None),
    };
    let state = match state_raw {
        "working" => Osc7501State::Working,
        "idle" => Osc7501State::Idle,
        "needs_approval" => Osc7501State::NeedsApproval,
        "blocked" => Osc7501State::Blocked,
        _ => return Err(ProtoError::Codec("unknown OSC 7501 state".into())),
    };
    Ok(OscEvent::Agent7501 { state, tag })
}

fn parse_osc_7577(payload: &str) -> Result<OscEvent, ProtoError> {
    if has_control_char(payload) || contains_bidi_control(payload) {
        return Err(ProtoError::Codec(
            "disallowed control char in OSC 7577".into(),
        ));
    }
    let (key, value) = payload
        .split_once('=')
        .ok_or_else(|| ProtoError::Codec("OSC 7577 missing '='".into()))?;
    if key.is_empty() || key.len() > 64 {
        return Err(ProtoError::Codec("invalid OSC 7577 key length".into()));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(ProtoError::Codec("invalid OSC 7577 key chars".into()));
    }
    if value.len() > 512 {
        return Err(ProtoError::FrameTooLarge {
            len: value.len(),
            cap: 512,
        });
    }
    Ok(OscEvent::Meta7577 {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_osc_8(payload: &str) -> Result<OscEvent, ProtoError> {
    let (params, uri) = payload
        .split_once(';')
        .ok_or_else(|| ProtoError::Codec("OSC 8 missing params separator".into()))?;
    if has_control_char(params) || has_control_char(uri) {
        return Err(ProtoError::Codec("control byte in OSC 8 payload".into()));
    }
    if contains_bidi_control(params) || contains_bidi_control(uri) {
        return Err(ProtoError::Codec("bidi override blocked in OSC 8".into()));
    }

    let mut id: Option<String> = None;
    for pair in params.split(':').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=')
            && k == "id"
        {
            if v.len() > 128 {
                return Err(ProtoError::FrameTooLarge {
                    len: v.len(),
                    cap: 128,
                });
            }
            id = Some(v.to_string());
        }
    }

    // Empty URI closes an active OSC 8 hyperlink span.
    if uri.is_empty() {
        return Ok(OscEvent::Hyperlink8 {
            id,
            uri: String::new(),
            has_bidi_controls: false,
        });
    }

    if uri.contains('\\')
        || uri.chars().any(|c| {
            c.is_whitespace() || matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{2060}')
        })
    {
        return Err(ProtoError::Codec(
            "disallowed whitespace, invisible char, or backslash in OSC 8 URI".into(),
        ));
    }

    let lower = uri.to_ascii_lowercase();
    let scheme_ok = if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        is_safe_http_authority(rest)
    } else if let Some(rest) = lower.strip_prefix("sharbh://v1/") {
        !rest.is_empty()
    } else if lower.starts_with("file://") {
        is_safe_local_file_uri(&lower)
    } else {
        false
    };
    if !scheme_ok {
        return Err(ProtoError::Codec("disallowed OSC 8 URI scheme".into()));
    }

    Ok(OscEvent::Hyperlink8 {
        id,
        uri: uri.to_string(),
        has_bidi_controls: false,
    })
}

fn is_safe_http_authority(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        return tail.strip_prefix(':').is_some_and(is_valid_port_digits);
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    port_opt.is_none_or(is_valid_port_digits)
}

fn is_valid_port_digits(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_safe_local_file_uri(lower_uri: &str) -> bool {
    let Some(rest) = lower_uri.strip_prefix("file://") else {
        return false;
    };
    if rest.contains('\\') || rest.contains("%5c") || rest.contains("%00") {
        return false;
    }
    if let Some(after_slash) = rest.strip_prefix('/') {
        return !after_slash.starts_with('/') && !after_slash.starts_with("%2f");
    }
    if let Some(after_host) = rest.strip_prefix("localhost/") {
        return !after_host.starts_with('/') && !after_host.starts_with("%2f");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc8_blocks_userinfo_backslash_unicode_ws_zero_width_and_encoded_unc() {
        let valid = [
            "\x1b]8;;https://sharbh.dev/docs\x07",
            "\x1b]8;;http://[::1]:8080/ok\x07",
            "\x1b]8;;file:///tmp/demo.rs\x07",
            "\x1b]8;;file://localhost/tmp/demo.rs\x07",
        ];
        for case in valid {
            assert!(
                parse_osc_sequence(case.as_bytes()).is_ok(),
                "expected valid OSC 8 URI: {case:?}"
            );
        }

        let blocked = [
            "\x1b]8;;https://trusted.example@evil.example/a\x07",
            "\x1b]8;;https://evil.example\\@trusted.example/a\x07",
            "\x1b]8;;https://?query\x07",
            "\x1b]8;;https://sharbh.dev:0/a\x07",
            "\x1b]8;;https://sharbh.dev:+443/a\x07",
            "\x1b]8;;https://sharbh.dev/\u{00A0}x\x07",
            "\x1b]8;;https://sharbh.dev/\u{200B}x\x07",
            "\x1b]8;;file:///%2f/evil.example/share\x07",
            "\x1b]8;;file://localhost/%2f/evil.example/share\x07",
            "\x1b]8;;file:///tmp/a%00b\x07",
        ];
        for case in blocked {
            assert!(
                parse_osc_sequence(case.as_bytes()).is_err(),
                "expected blocked OSC 8 URI: {case:?}"
            );
        }
    }
}
