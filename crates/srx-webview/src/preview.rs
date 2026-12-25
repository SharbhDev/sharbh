//! SSRF-guarded link preview validator (`FF-008`) reusing `srx-sandbox` IP rules and `PreviewProxy`.

use crate::types::WebviewError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::EgressTier;
use srx_sandbox::{DEFAULT_MAX_REDIRECTS, LoopbackPreviewProxy, PreviewProxy, check_ip_allowed};
use std::net::IpAddr;

/// Maximum UTF-8 bytes allowed in a link preview title.
pub const MAX_PREVIEW_TITLE_BYTES: usize = 160;
/// Maximum UTF-8 bytes allowed in a link preview description.
pub const MAX_PREVIEW_DESC_BYTES: usize = 320;
/// Maximum byte length allowed for one preview or navigation URL.
pub const MAX_URL_BYTES: usize = 4_096;
/// Maximum number of pre-resolved DNS IP addresses accepted per hop.
pub const MAX_RESOLVED_IPS: usize = 64;

/// Single redirect hop `(url, resolved_ips)` validated before dialing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRedirectHop {
    pub url: String,
    pub resolved_ips: Vec<IpAddr>,
}

/// Request descriptor validated before routing a link preview through `srx-proxy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPreviewRequest {
    pub url: String,
    pub resolved_ips: Vec<IpAddr>,
    pub egress_tier: EgressTier,
    #[serde(default)]
    pub allow_lan_rfc1918: bool,
    #[serde(default)]
    pub redirect_hops: Vec<PreviewRedirectHop>,
}

/// Pinned final target approved for `srx-proxy` link preview fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedPreviewTarget {
    pub final_url: String,
    pub origin: String,
    pub pinned_ip: Option<IpAddr>,
    pub redirect_count: usize,
    pub via_preview_proxy: bool,
}

/// Sanitized link preview card safe to display inside `srx-ui`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPreviewCard {
    pub url: String,
    pub title: String,
    pub description: String,
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    trimmed.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn validate_authority(authority: &str, raw: &str) -> Result<(), WebviewError> {
    if authority.is_empty() || authority.contains('@') {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "invalid_or_credentialed_authority".to_owned(),
        });
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, rest)) = after_open.split_once(']') else {
            return Err(WebviewError::SsrfDenied {
                target: raw.to_owned(),
                rule: "malformed_ipv6_host".to_owned(),
            });
        };
        if v6.is_empty() || v6.contains('%') || v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(WebviewError::SsrfDenied {
                target: raw.to_owned(),
                rule: "malformed_ipv6_host".to_owned(),
            });
        }
        if !rest.is_empty() {
            let Some(port) = rest.strip_prefix(':') else {
                return Err(WebviewError::SsrfDenied {
                    target: raw.to_owned(),
                    rule: "malformed_ipv6_authority".to_owned(),
                });
            };
            if !is_valid_port(port) {
                return Err(WebviewError::SsrfDenied {
                    target: raw.to_owned(),
                    rule: "invalid_port".to_owned(),
                });
            }
        }
        return Ok(());
    }
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() || port.contains(':') || !is_valid_port(port) {
                return Err(WebviewError::SsrfDenied {
                    target: raw.to_owned(),
                    rule: "invalid_host_or_port".to_owned(),
                });
            }
            host
        }
        None => authority,
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "invalid_host_characters".to_owned(),
        });
    }
    let host_trimmed = host.strip_suffix('.').unwrap_or(host);
    if host_trimmed.is_empty()
        || host_trimmed.len() > 253
        || host_trimmed
            .split('.')
            .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "invalid_host_label".to_owned(),
        });
    }
    if is_non_canonical_numeric_ipv4(host) {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "non_canonical_numeric_host".to_owned(),
        });
    }
    let has_numeric_tld = host_trimmed.contains('.')
        && host_trimmed.parse::<std::net::Ipv4Addr>().is_err()
        && host_trimmed
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()));
    if has_numeric_tld {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "numeric_tld_host".to_owned(),
        });
    }
    Ok(())
}

/// Extracts `scheme://authority` from an `http` or `https` URL, rejecting credentials.
pub fn extract_url_origin(raw: &str) -> Result<String, WebviewError> {
    if raw.len() > MAX_URL_BYTES
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::SsrfDenied {
            target: raw.chars().take(128).collect(),
            rule: "invalid_url_characters_or_length".to_owned(),
        });
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "missing_url_scheme".to_owned(),
        });
    };
    let lower_scheme = scheme.to_ascii_lowercase();
    if lower_scheme != "http" && lower_scheme != "https" {
        return Err(WebviewError::SsrfDenied {
            target: raw.to_owned(),
            rule: "scheme_not_http_or_https".to_owned(),
        });
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    validate_authority(authority, raw)?;
    Ok(format!(
        "{lower_scheme}://{}",
        authority.to_ascii_lowercase()
    ))
}

/// Extracts the bare hostname (IPv6 brackets stripped) from an `http`/`https` URL.
pub fn extract_url_host(raw: &str) -> Result<String, WebviewError> {
    let origin = extract_url_origin(raw)?;
    let (_, authority) = origin.split_once("://").unwrap_or(("http", &origin));
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, _)) = after_open.split_once(']') else {
            return Err(WebviewError::SsrfDenied {
                target: raw.to_owned(),
                rule: "malformed_ipv6_host".to_owned(),
            });
        };
        return Ok(v6.to_owned());
    }
    Ok(authority.split(':').next().unwrap_or("").to_owned())
}

/// Returns `true` when `host` is `localhost` or parses as a loopback or unspecified IP address.
pub fn is_loopback_host_or_ip(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    lower.parse::<IpAddr>().is_ok_and(|ip| {
        ip.is_loopback()
            || ip.is_unspecified()
            || matches!(
                ip,
                IpAddr::V6(v6)
                    if v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            )
    })
}

fn validate_single_hop(
    url: &str,
    resolved_ips: &[IpAddr],
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    now_ns: i64,
) -> Result<(String, Option<IpAddr>, bool), WebviewError> {
    let origin = extract_url_origin(url)?;
    let host = extract_url_host(url)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();

    if lower_host.ends_with(".localhost")
        || lower_host.ends_with(".localdomain")
        || is_loopback_host_or_ip(&lower_host)
    {
        if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
            return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
        }
        let Some(proxy) = preview_proxy else {
            return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
        };
        let routes = proxy
            .list_routes(now_ns)
            .map_err(|e| WebviewError::Storage(e.to_string()))?;
        if !routes
            .iter()
            .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host))
        {
            return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
        }
        return Ok((origin, None, true));
    }

    if egress_tier == EgressTier::AirgapLocal {
        return Err(WebviewError::SsrfDenied {
            target: url.to_owned(),
            rule: "airgap_local_denied".to_owned(),
        });
    }
    if resolved_ips.len() > MAX_RESOLVED_IPS {
        return Err(WebviewError::SsrfDenied {
            target: url.to_owned(),
            rule: format!("resolved_ips_exceeded_max_{MAX_RESOLVED_IPS}"),
        });
    }
    if resolved_ips.is_empty() {
        return Err(WebviewError::SsrfDenied {
            target: url.to_owned(),
            rule: "missing_pinned_dns_ips".to_owned(),
        });
    }
    if let Ok(literal_ip) = lower_host.parse::<IpAddr>() {
        check_ip_allowed(literal_ip, egress_tier, allow_lan_rfc1918).map_err(|e| {
            WebviewError::SsrfDenied {
                target: literal_ip.to_string(),
                rule: e.to_string(),
            }
        })?;
        if !resolved_ips.iter().all(|ip| *ip == literal_ip) {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: "literal_ip_resolved_mismatch".to_owned(),
            });
        }
    }
    for ip in resolved_ips {
        check_ip_allowed(*ip, egress_tier, allow_lan_rfc1918).map_err(|e| {
            WebviewError::SsrfDenied {
                target: ip.to_string(),
                rule: e.to_string(),
            }
        })?;
    }
    Ok((origin, Some(resolved_ips[0]), false))
}

/// Validates initial target and all redirect hops before pinning an IP for `srx-proxy`.
pub fn validate_link_preview_request(
    req: &LinkPreviewRequest,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    now_ns: i64,
) -> Result<PinnedPreviewTarget, WebviewError> {
    if req.redirect_hops.len() > usize::from(DEFAULT_MAX_REDIRECTS) {
        return Err(WebviewError::SsrfDenied {
            target: req.url.clone(),
            rule: format!("redirect_limit_exceeded_max_{DEFAULT_MAX_REDIRECTS}"),
        });
    }
    let (mut origin, mut pinned_ip, mut via_proxy) = validate_single_hop(
        &req.url,
        &req.resolved_ips,
        req.egress_tier,
        req.allow_lan_rfc1918,
        preview_proxy,
        now_ns,
    )?;
    let mut final_url = req.url.clone();
    for hop in &req.redirect_hops {
        let (hop_origin, hop_ip, hop_proxy) = validate_single_hop(
            &hop.url,
            &hop.resolved_ips,
            req.egress_tier,
            req.allow_lan_rfc1918,
            preview_proxy,
            now_ns,
        )?;
        final_url = hop.url.clone();
        origin = hop_origin;
        pinned_ip = hop_ip;
        via_proxy = hop_proxy;
    }
    Ok(PinnedPreviewTarget {
        final_url,
        origin,
        pinned_ip,
        redirect_count: req.redirect_hops.len(),
        via_preview_proxy: via_proxy,
    })
}

fn push_single_space(out: &mut String) {
    if !out.is_empty() && !out.ends_with(' ') {
        out.push(' ');
    }
}

fn is_tag_name_boundary(byte: Option<u8>) -> bool {
    match byte {
        None | Some(b'>' | b'/') => true,
        Some(b) => b.is_ascii_whitespace(),
    }
}

fn starts_with_ascii_tag(bytes: &[u8], start: usize, tag: &[u8]) -> bool {
    let Some(end) = start.checked_add(tag.len()) else {
        return false;
    };
    let Some(slice) = bytes.get(start..end) else {
        return false;
    };
    slice.eq_ignore_ascii_case(tag) && is_tag_name_boundary(bytes.get(end).copied())
}

fn find_closing_tag_end(bytes: &[u8], from: usize, tag: &[u8]) -> usize {
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && bytes.get(i + 1) == Some(&b'/')
            && starts_with_ascii_tag(bytes, i + 2, tag)
        {
            let mut j = i + 2 + tag.len();
            while j < bytes.len() {
                if bytes[j] == b'>' {
                    return j + 1;
                }
                j += 1;
            }
            return bytes.len();
        }
        i += 1;
    }
    bytes.len()
}

fn find_tag_end(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'>' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        out.push(ch);
    }
    out
}

fn find_comment_end(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    while i + 2 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>' {
            return i + 3;
        }
        i += 1;
    }
    bytes.len()
}

fn strip_html_and_scrub(raw: &str, max_bytes: usize) -> String {
    let no_ansi = strip_ansi_sequences(raw);
    let bytes = no_ansi.as_bytes();
    let mut out = String::with_capacity(no_ansi.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes.get(i..i + 4) == Some(b"<!--") {
                i = find_comment_end(bytes, i + 4);
                push_single_space(&mut out);
                continue;
            }
            let block_tag: Option<&[u8]> = if starts_with_ascii_tag(bytes, i + 1, b"script") {
                Some(b"script")
            } else if starts_with_ascii_tag(bytes, i + 1, b"style") {
                Some(b"style")
            } else {
                None
            };
            if let Some(tag) = block_tag {
                let open_end = find_tag_end(bytes, i + 1 + tag.len());
                i = if open_end < bytes.len() {
                    find_closing_tag_end(bytes, open_end, tag)
                } else {
                    bytes.len()
                };
            } else {
                i = find_tag_end(bytes, i + 1);
            }
            push_single_space(&mut out);
            continue;
        }
        let Some(ch) = no_ansi.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        i += ch.len_utf8();
        if ch.is_ascii_whitespace() {
            push_single_space(&mut out);
        } else if !ch.is_control() && !crate::is_invisible_format(ch) {
            out.push(ch);
        }
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&out);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn scrub_url_bounded(raw: &str, max_bytes: usize) -> String {
    let no_ansi = strip_ansi_sequences(raw);
    let cleaned: String = no_ansi
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// Strips HTML tags, control chars, and detected secrets from link preview card text.
pub fn sanitize_link_preview_card(url: &str, title: &str, description: &str) -> LinkPreviewCard {
    LinkPreviewCard {
        url: scrub_url_bounded(url, MAX_URL_BYTES),
        title: strip_html_and_scrub(title, MAX_PREVIEW_TITLE_BYTES),
        description: strip_html_and_scrub(description, MAX_PREVIEW_DESC_BYTES),
    }
}

#[cfg(test)]
mod tests {
    use super::strip_html_and_scrub;

    #[test]
    fn strip_html_removes_script_body_and_redacts_adjacent_secret() {
        let out = strip_html_and_scrub("<script>x</script>AKIAIOSFODNN7EXAMPLE123456", 320);
        assert!(!out.contains("<script>"));
        assert!(!out.starts_with('x'));
        assert!(!out.contains("AKIAIOSFODNN7"));
    }

    #[test]
    fn strip_html_handles_uppercase_script_with_attributes() {
        let out = strip_html_and_scrub(
            "<SCRIPT type=\"text/javascript\">alert(1)</SCRIPT>Docs",
            320,
        );
        assert_eq!(out, "Docs");
    }

    #[test]
    fn strip_html_removes_style_body_and_redacts_token() {
        let out = strip_html_and_scrub(
            "<style>body{color:red}</style>ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            320,
        );
        assert!(!out.contains("body{color:red}"));
        assert!(!out.contains("ghp_abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn strip_html_preserves_boundary_space_across_inline_tags() {
        let out = strip_html_and_scrub("<b>prefix</b>AKIAIOSFODNN7EXAMPLE123456", 320);
        assert!(out.starts_with("prefix"));
        assert!(!out.contains("AKIAIOSFODNN7"));
    }

    #[test]
    fn strip_html_drops_unclosed_script_tail() {
        let out = strip_html_and_scrub("safe<script>leak()", 320);
        assert_eq!(out, "safe");
    }

    #[test]
    fn strip_html_keeps_normal_tag_text_and_collapses_whitespace() {
        assert_eq!(strip_html_and_scrub("<b>Docs</b>", 160), "Docs");
        assert_eq!(
            strip_html_and_scrub("  hello\t\n<p>world</p>  ", 160),
            "hello world"
        );
    }

    #[test]
    fn strip_html_removes_comments_and_ansi_split_secrets_and_blocks_numeric_tld() {
        assert_eq!(
            strip_html_and_scrub("before<!-- a > hidden -->after", 160),
            "before after"
        );
        let ansi_tok = "tok ghp_123456\x1b[31m7890abcdefghijklmnop";
        let clean = strip_html_and_scrub(ansi_tok, 160);
        assert!(!clean.contains("ghp_123456"));
        assert!(!clean.contains("[31m"));

        assert!(super::extract_url_origin("https://evil.123/path").is_err());
        let card = super::sanitize_link_preview_card(
            "https://example.org/ghp_123456\x1b[31m7890abcdefghijklmnop",
            "Title",
            "Desc",
        );
        assert!(!card.url.contains("ghp_123456"));
        assert!(!card.url.contains("[31m"));
    }
}
