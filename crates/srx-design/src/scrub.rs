//! Fail-closed DOM and CSS secret scrubbing before returning Design Mode data to agents.

use crate::sourcemap::SourceNavigationTarget;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::TrustRank;
use srx_webview::ElementRef;
use std::collections::BTreeMap;

/// Maximum CSS token diffs emitted per inspected element.
pub const MAX_CSS_DIFF_PROPS: usize = 128;
/// Maximum byte length of a CSS property name.
pub const MAX_CSS_PROP_NAME_BYTES: usize = 128;
/// Maximum byte length of a CSS property value.
pub const MAX_CSS_PROP_VALUE_BYTES: usize = 512;
/// Maximum byte length of a sanitized CSS selector.
pub const MAX_SELECTOR_BYTES: usize = 256;
/// Maximum byte length of a sanitized HTML tag name.
pub const MAX_TAG_NAME_BYTES: usize = 64;
/// Maximum byte length of a text excerpt (dropped completely for password/hidden inputs).
pub const MAX_TEXT_EXCERPT_BYTES: usize = 512;
/// Maximum byte length of a sanitized element handle returned to agents.
pub const MAX_ELEMENT_HANDLE_BYTES: usize = 128;

const REDACTED_MARKER: &str = "[REDACTED:SRX]";

/// Optional 0-based generated bundle location captured by the browser inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedSourceHint {
    pub generated_line: u32,
    pub generated_column: u32,
}

/// Raw DOM inspection envelope produced inside the browser process.
/// Never serialize or forward this struct directly to `srx-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDomInspection {
    pub element_ref: ElementRef,
    pub tag_name: String,
    pub input_type: Option<String>,
    pub css_selector: String,
    pub attributes: BTreeMap<String, String>,
    pub computed_styles: BTreeMap<String, String>,
    pub proposed_styles: BTreeMap<String, String>,
    pub text_excerpt: Option<String>,
    pub raw_html: Option<String>,
    pub cookies: Option<String>,
    pub auth_headers: Option<BTreeMap<String, String>>,
    pub source_hint: Option<GeneratedSourceHint>,
}

/// Sanitized single CSS property diff (`before != after`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CssTokenDiff {
    pub property: String,
    pub before: String,
    pub after: String,
}

/// Workspace-relative source location returned to agents (never leaks host absolute paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedSourceLocation {
    pub relative_path: String,
    pub line: u32,
    pub column: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Agent-safe Design Mode inspection payload (`FF-098`, `TrustRank::UntrustedExternal`).
///
/// Structurally omits `raw_html`, `cookies`, `auth_headers`, raw `attributes`, and password text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedDesignPayload {
    pub trust_rank: TrustRank,
    pub element_handle: String,
    pub frame_epoch: u64,
    pub role: String,
    pub tag_name: String,
    pub css_selector: String,
    pub css_token_diffs: Vec<CssTokenDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_location: Option<SanitizedSourceLocation>,
    pub redaction_count: usize,
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn is_valid_css_prop_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CSS_PROP_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_hidden_or_line_sep(c: char) -> bool {
    crate::is_invisible_format(c)
        || matches!(
            c,
            '\u{2028}'..='\u{2029}' | '\u{2065}' | '\u{206A}'..='\u{206F}'
        )
}

fn is_sensitive_attr_key(key: &str) -> bool {
    let cleaned: String = key
        .chars()
        .filter(|c| !c.is_control() && !is_hidden_or_line_sep(*c))
        .collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    lower.starts_with("on")
        || matches!(
            lower.as_str(),
            "value"
                | "cookie"
                | "set-cookie"
                | "authorization"
                | "password"
                | "token"
                | "csrf"
                | "x-csrf-token"
                | "api-key"
                | "apikey"
                | "secret"
        )
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("cookie")
        || lower.contains("auth")
        || lower.contains("csrf")
}

fn is_sensitive_input_type(input_type: Option<&str>) -> bool {
    let Some(raw) = input_type else {
        return false;
    };
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_hidden_or_line_sep(*c))
        .collect();
    matches!(
        cleaned.trim().to_ascii_lowercase().as_str(),
        "password" | "hidden"
    )
}

fn consume_until_st(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut prev_esc = false;
    for nc in chars.by_ref() {
        if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
            break;
        }
        prev_esc = nc == '\x1b';
    }
}

fn strip_ansi_and_bidi_keep_newlines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    consume_until_st(&mut chars);
                }
                Some(_) => {
                    for nc in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&nc) {
                            break;
                        }
                    }
                }
                None => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            consume_until_st(&mut chars);
            continue;
        }
        if is_hidden_or_line_sep(c) {
            continue;
        }
        if c.is_control() && !matches!(c, '\r' | '\n' | '\t') {
            continue;
        }
        out.push(c);
    }
    out
}

fn strip_control_and_bidi(input: &str) -> String {
    let cleaned = strip_ansi_and_bidi_keep_newlines(input);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn sanitize_error_text(raw: &str) -> String {
    truncate_utf8(&strip_control_and_bidi(raw), 512)
}

fn redact_auth_scheme(input: &str, scheme: &str, redactions: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(scheme) {
        let match_idx = pos + rel;
        let after_scheme = match_idx + scheme.len();
        let left_ok = match_idx == 0
            || !input[..match_idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        out.push_str(&input[pos..after_scheme]);
        if !left_ok {
            pos = after_scheme;
            continue;
        }
        let ws_len = input[after_scheme..]
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let tok_start = after_scheme + ws_len;
        out.push_str(&input[after_scheme..tok_start]);
        let tail = &input[tok_start..];
        if tail.starts_with(REDACTED_MARKER) {
            out.push_str(REDACTED_MARKER);
            pos = tok_start + REDACTED_MARKER.len();
            continue;
        }
        let tok_len = tail
            .bytes()
            .take_while(|b| {
                !b.is_ascii_whitespace() && !matches!(*b, b'"' | b'\'' | b';' | b',' | b')' | b'>')
            })
            .count();
        if tok_len > 0 {
            out.push_str(REDACTED_MARKER);
            *redactions += 1;
            pos = tok_start + tok_len;
        } else {
            pos = tok_start;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn redact_header_lines(input: &str, prefix: &str, redactions: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(prefix) {
        let match_idx = pos + rel;
        let val_start = match_idx + prefix.len();
        out.push_str(&input[pos..val_start]);
        let line_end_rel = input[val_start..]
            .find(['\r', '\n'])
            .unwrap_or(input.len() - val_start);
        let val_end = val_start + line_end_rel;
        let tail = &input[val_start..val_end];
        if tail.trim_start().starts_with(REDACTED_MARKER) {
            out.push_str(tail);
        } else if !tail.trim().is_empty() {
            out.push(' ');
            out.push_str(REDACTED_MARKER);
            *redactions += 1;
        }
        pos = val_end;
    }
    out.push_str(&input[pos..]);
    out
}

fn redact_kv_secret(input: &str, key: &str, redactions: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(key) {
        let match_idx = pos + rel;
        let val_start = match_idx + key.len();
        let left_ok = match_idx == 0
            || !input[..match_idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        out.push_str(&input[pos..val_start]);
        if !left_ok {
            pos = val_start;
            continue;
        }
        let tail = &input[val_start..];
        if tail.starts_with(REDACTED_MARKER) {
            out.push_str(REDACTED_MARKER);
            pos = val_start + REDACTED_MARKER.len();
            continue;
        }
        let val_len = tail
            .bytes()
            .take_while(|b| {
                !b.is_ascii_whitespace()
                    && !matches!(*b, b';' | b'&' | b'"' | b'\'' | b',' | b')' | b'>')
            })
            .count();
        if val_len > 0 {
            out.push_str(REDACTED_MARKER);
            *redactions += 1;
            pos = val_start + val_len;
        } else {
            pos = val_start;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn redact_bearer_and_headers(input: &str, redactions: &mut usize) -> String {
    let mut out = redact_auth_scheme(input, "bearer ", redactions);
    out = redact_auth_scheme(&out, "basic ", redactions);
    for prefix in [
        "set-cookie:",
        "cookie:",
        "authorization:",
        "proxy-authorization:",
        "x-api-key:",
        "x-auth-token:",
        "x-csrf-token:",
        "x-xsrf-token:",
        "x-session-token:",
        "x-access-token:",
    ] {
        out = redact_header_lines(&out, prefix, redactions);
    }
    for key in [
        "sessionid=",
        "session=",
        "csrf=",
        "token=",
        "access_token=",
        "refresh_token=",
        "id_token=",
        "client_secret=",
        "private_key=",
        "jwt=",
        "api_key=",
        "apikey=",
        "password=",
        "passwd=",
        "pass=",
        "secret=",
        "auth=",
    ] {
        out = redact_kv_secret(&out, key, redactions);
    }
    out
}

fn redact_jwts(input: &str, redactions: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("eyJ") {
        out.push_str(&rest[..pos]);
        let candidate = &rest[pos..];
        let tok_len = candidate
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
            .count();
        let token = &candidate[..tok_len];
        let trimmed = token.trim_end_matches('.');
        let trailing = &token[trimmed.len()..];
        if trimmed.len() >= 20
            && trimmed.split('.').count() == 3
            && trimmed.split('.').all(|p| !p.is_empty())
        {
            out.push_str(REDACTED_MARKER);
            out.push_str(trailing);
            *redactions += 1;
        } else {
            out.push_str(token);
        }
        rest = &candidate[tok_len..];
    }
    out.push_str(rest);
    out
}

fn redact_url_userinfo(input: &str, redactions: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("://") {
        let auth_start = pos + rel + 3;
        out.push_str(&input[pos..auth_start]);
        let rest = &input[auth_start..];
        let auth_end_rel = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | '>' | ';')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end_rel];
        if let Some((userinfo, host_port)) = authority.rsplit_once('@') {
            if !userinfo.is_empty() && !host_port.is_empty() && userinfo != REDACTED_MARKER {
                out.push_str(REDACTED_MARKER);
                out.push('@');
                out.push_str(host_port);
                *redactions += 1;
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        pos = auth_start + auth_end_rel;
    }
    out.push_str(&input[pos..]);
    out
}

fn scrub_text(
    matcher: &LinearSecretMatcher,
    raw: &str,
    max_bytes: usize,
    redactions: &mut usize,
) -> String {
    let pre_clean = strip_ansi_and_bidi_keep_newlines(raw);
    let (stage1, hits) = matcher.redact(&pre_clean);
    *redactions += hits as usize;
    let stage2 = redact_bearer_and_headers(&stage1, redactions);
    let stage2b = redact_url_userinfo(&stage2, redactions);
    let stage3 = redact_jwts(&stage2b, redactions);
    let stage4 = strip_control_and_bidi(&stage3);
    truncate_utf8(&stage4, max_bytes)
}

/// Scrubs a [`RawDomInspection`] into an agent-safe [`SanitizedDesignPayload`].
pub fn scrub_dom_inspection(
    raw: &RawDomInspection,
    resolved_source: Option<&SourceNavigationTarget>,
) -> SanitizedDesignPayload {
    let matcher = LinearSecretMatcher::new();
    let mut redaction_count: usize = 0;

    // Structurally drop cookies, auth headers, and raw HTML.
    if raw.cookies.as_ref().is_some_and(|c| !c.is_empty()) {
        redaction_count += 1;
    }
    if raw.raw_html.as_ref().is_some_and(|h| !h.is_empty()) {
        redaction_count += 1;
    }
    if let Some(headers) = &raw.auth_headers {
        redaction_count += headers.len();
    }

    // Count dropped sensitive attributes (value/cookie/token/csrf/on*).
    for key in raw.attributes.keys() {
        if is_sensitive_attr_key(key) {
            redaction_count += 1;
        }
    }

    // Never retain password or hidden field text excerpts; scrub check counts if present.
    if let Some(excerpt) = &raw.text_excerpt
        && !excerpt.is_empty()
        && is_sensitive_input_type(raw.input_type.as_deref())
    {
        redaction_count += 1;
    }
    let _ = MAX_TEXT_EXCERPT_BYTES;

    let role = scrub_text(
        &matcher,
        &raw.element_ref.role,
        MAX_TAG_NAME_BYTES,
        &mut redaction_count,
    );
    let tag_name = scrub_text(
        &matcher,
        &raw.tag_name,
        MAX_TAG_NAME_BYTES,
        &mut redaction_count,
    );
    let css_selector = scrub_text(
        &matcher,
        &raw.css_selector,
        MAX_SELECTOR_BYTES,
        &mut redaction_count,
    );

    let mut css_token_diffs = Vec::new();
    for (prop, after_raw) in &raw.proposed_styles {
        if css_token_diffs.len() >= MAX_CSS_DIFF_PROPS {
            break;
        }
        if !is_valid_css_prop_name(prop) {
            redaction_count += 1;
            continue;
        }
        let before_raw = raw
            .computed_styles
            .get(prop)
            .map(String::as_str)
            .unwrap_or_default();
        if before_raw == after_raw.as_str() {
            continue;
        }
        let before = scrub_text(
            &matcher,
            before_raw,
            MAX_CSS_PROP_VALUE_BYTES,
            &mut redaction_count,
        );
        let after = scrub_text(
            &matcher,
            after_raw,
            MAX_CSS_PROP_VALUE_BYTES,
            &mut redaction_count,
        );
        css_token_diffs.push(CssTokenDiff {
            property: prop.clone(),
            before,
            after,
        });
    }

    let element_handle = scrub_text(
        &matcher,
        &raw.element_ref.handle,
        MAX_ELEMENT_HANDLE_BYTES,
        &mut redaction_count,
    );
    let source_location = resolved_source.map(|src| SanitizedSourceLocation {
        relative_path: scrub_text(
            &matcher,
            &src.relative_path.to_string_lossy().replace('\\', "/"),
            crate::sourcemap::MAX_SOURCE_PATH_BYTES,
            &mut redaction_count,
        ),
        line: src.line,
        column: src.column,
        symbol: src
            .symbol_name
            .as_deref()
            .map(|sym| scrub_text(&matcher, sym, MAX_TAG_NAME_BYTES, &mut redaction_count)),
    });

    SanitizedDesignPayload {
        trust_rank: TrustRank::UntrustedExternal,
        element_handle,
        frame_epoch: raw.element_ref.frame_epoch,
        role,
        tag_name,
        css_selector,
        css_token_diffs,
        source_location,
        redaction_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn strips_cookies_tokens_jwts_and_password_values() -> Result<(), Box<dyn std::error::Error>> {
        let gh_tok = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        let sk_tok = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signaturevalue12345";
        let pw = "SuperSecretPassword!9";
        let cookie = "sessionid=abc123secretcookie; HttpOnly";

        let mut attrs = BTreeMap::new();
        attrs.insert("value".to_owned(), pw.to_owned());
        attrs.insert("onclick".to_owned(), "steal()".to_owned());

        let mut computed = BTreeMap::new();
        computed.insert("color".to_owned(), "rgb(0, 0, 0)".to_owned());
        computed.insert("--bg".to_owned(), format!("Bearer {sk_tok}"));

        let mut proposed = BTreeMap::new();
        proposed.insert("color".to_owned(), "rgb(255, 255, 255)".to_owned());
        proposed.insert("--bg".to_owned(), format!("url(https://x?k={gh_tok})"));

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), format!("Bearer {jwt}"));

        let raw = RawDomInspection {
            element_ref: ElementRef {
                handle: "@e3".to_owned(),
                frame_epoch: 7,
                role: "textbox".to_owned(),
                accessible_name: pw.to_owned(),
            },
            tag_name: "input".to_owned(),
            input_type: Some("password".to_owned()),
            css_selector: format!("input[data-jwt='{jwt}']"),
            attributes: attrs,
            computed_styles: computed,
            proposed_styles: proposed,
            text_excerpt: Some(pw.to_owned()),
            raw_html: Some(format!("<input type=\"password\" value=\"{pw}\">")),
            cookies: Some(cookie.to_owned()),
            auth_headers: Some(headers),
            source_hint: Some(GeneratedSourceHint {
                generated_line: 0,
                generated_column: 0,
            }),
        };

        let src = SourceNavigationTarget {
            relative_path: PathBuf::from("src/Login.tsx"),
            canonical_path: PathBuf::from("/private/tmp/repo/src/Login.tsx"),
            line: 12,
            column: 4,
            symbol_name: Some("LoginForm".to_owned()),
        };

        let payload = scrub_dom_inspection(&raw, Some(&src));
        assert_eq!(payload.trust_rank, TrustRank::UntrustedExternal);
        assert!(payload.redaction_count >= 5);

        let json = serde_json::to_string(&payload)?;
        for forbidden in [
            gh_tok.as_str(),
            sk_tok.as_str(),
            jwt,
            pw,
            "abc123secretcookie",
            "steal()",
            "/private/tmp/repo",
        ] {
            assert!(!json.contains(forbidden), "leaked secret: {forbidden}");
        }
        assert!(json.contains("src/Login.tsx"));
        assert!(json.contains("rgb(255, 255, 255)"));
        Ok(())
    }

    #[test]
    fn redacts_multiple_occurrences_and_scrubs_handle_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let tok1 = "first_bearer_val";
        let tok2 = "second_bearer_val";
        let basic = "dXNlcjpzZWNyZXQ=";
        let qp1 = "tok_one_val";
        let qp2 = "tok_two_val";
        let ak = "api_key_secret_99";
        let at = "access_token_secret_88";
        let pad = "x".repeat(200);

        let mut computed = BTreeMap::new();
        computed.insert("--a".to_owned(), "none".to_owned());
        computed.insert("--b".to_owned(), "none".to_owned());
        let mut proposed = BTreeMap::new();
        proposed.insert(
            "--a".to_owned(),
            format!("Bearer {tok1}, Bearer  {tok2}, Basic {basic}"),
        );
        proposed.insert(
            "--b".to_owned(),
            format!("token={qp1}&token={qp2}&api_key={ak}&access_token={at}"),
        );

        let raw = RawDomInspection {
            element_ref: ElementRef {
                handle: format!("\x1b[31m\u{202e}@e1 Bearer {tok1} {pad}"),
                frame_epoch: 1,
                role: "button".to_owned(),
                accessible_name: "ok".to_owned(),
            },
            tag_name: "button".to_owned(),
            input_type: None,
            css_selector: "button".to_owned(),
            attributes: BTreeMap::new(),
            computed_styles: computed,
            proposed_styles: proposed,
            text_excerpt: None,
            raw_html: None,
            cookies: None,
            auth_headers: None,
            source_hint: None,
        };

        let payload = scrub_dom_inspection(&raw, None);
        assert!(payload.element_handle.len() <= MAX_ELEMENT_HANDLE_BYTES);
        assert!(!payload.element_handle.contains('\x1b'));
        assert!(!payload.element_handle.contains('\u{202e}'));
        assert!(!payload.element_handle.contains(tok1));

        let json = serde_json::to_string(&payload)?;
        for secret in [tok1, tok2, basic, qp1, qp2, ak, at] {
            assert!(!json.contains(secret), "leaked multi-occurrence: {secret}");
        }
        Ok(())
    }

    #[test]
    fn redacts_url_userinfo_strips_line_separators_and_catches_control_split_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut attrs = BTreeMap::new();
        attrs.insert("pa\x07\u{206A}ssword".to_owned(), "hunter2".to_owned());
        let mut computed = BTreeMap::new();
        computed.insert("--bg".to_owned(), "none".to_owned());
        let mut proposed = BTreeMap::new();
        proposed.insert(
            "--bg".to_owned(),
            "url(https://alice:top_secret_pw@cdn.example.com/a.png)\u{2028}ok".to_owned(),
        );

        let raw = RawDomInspection {
            element_ref: ElementRef {
                handle: "@e1".to_owned(),
                frame_epoch: 1,
                role: "textbox".to_owned(),
                accessible_name: "ok".to_owned(),
            },
            tag_name: "input".to_owned(),
            input_type: Some("pass\u{206A}word".to_owned()),
            css_selector: "input\u{2029}.auth".to_owned(),
            attributes: attrs,
            computed_styles: computed,
            proposed_styles: proposed,
            text_excerpt: Some("secret-val".to_owned()),
            raw_html: None,
            cookies: None,
            auth_headers: None,
            source_hint: None,
        };

        let payload = scrub_dom_inspection(&raw, None);
        assert!(payload.redaction_count >= 3);
        assert!(!payload.css_selector.contains('\u{2029}'));
        let json = serde_json::to_string(&payload)?;
        assert!(!json.contains("top_secret_pw"));
        assert!(!json.contains('\u{2028}'));
        assert!(json.contains("[REDACTED:SRX]@cdn.example.com"));
        Ok(())
    }
}
