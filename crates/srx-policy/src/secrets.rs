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

/// Offset and rule identifier for one secret match (`K-INV-12`: zero plaintext).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretMatchHit {
    pub rule_id: &'static str,
    pub byte_offset: usize,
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
];

const SECRET_PREFIX_RULE_IDS: &[&str] = &[
    "SECRET_AWS_AKIA",
    "SECRET_AWS_ASIA",
    "SECRET_HF_TOKEN",
    "SECRET_SRX_GW",
    "SECRET_SRX_HUB",
    "SECRET_SRX_ZEN",
    "SECRET_SRX_GO",
    "SECRET_GITHUB_GHP",
    "SECRET_GITHUB_GHO",
    "SECRET_GITHUB_GHS",
    "SECRET_GITHUB_GHU",
    "SECRET_GITHUB_GHR",
    "SECRET_GITHUB_PAT",
    "SECRET_ANTHROPIC_KEY",
    "SECRET_OPENAI_PROJ_KEY",
    "SECRET_SK_KEY",
    "SECRET_SLACK_BOT",
    "SECRET_SLACK_USER",
    "SECRET_SLACK_APP",
    "SECRET_SLACK_LEGACY",
    "SECRET_SLACK_REFRESH",
    "SECRET_GOOGLE_API_KEY",
    "SECRET_GITLAB_PAT",
    "SECRET_PYPI_TOKEN",
    "SECRET_WEBHOOK_SECRET",
    "SECRET_STRIPE_SECRET",
    "SECRET_STRIPE_RESTRICTED",
];

const CASE_INSENSITIVE_SECRET_PREFIXES: &[&str] = &[
    "SRX-PQC-SK1:",
    "SRX-PQC-WRAP1:",
    "SRX-RK1-",
    "SRX-SECRET:",
    "-----BEGIN ",
    "Bearer ",
    "Bearer\t",
];
const CASE_INSENSITIVE_SECRET_RULE_IDS: &[&str] = &[
    "SECRET_SRX_PQC_SK1",
    "SECRET_SRX_PQC_WRAP1",
    "SECRET_SRX_RK1",
    "SECRET_SRX_SECRET",
    "SECRET_PEM_HEADER",
    "SECRET_BEARER_TOKEN",
    "SECRET_BEARER_TOKEN",
];

const REDACTION_TOKEN: &str = "[REDACTED:SRX]";

/// `aho-corasick` DFA implementation of [`SecretMatcher`].
#[derive(Debug)]
pub struct LinearSecretMatcher {
    automaton: AhoCorasick,
    ci_automaton: AhoCorasick,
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
        let ci_automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .ascii_case_insensitive(true)
            .build(CASE_INSENSITIVE_SECRET_PREFIXES)
            .unwrap_or_else(|e| panic!("static ci secret prefix table must compile: {e}"));
        Self {
            automaton,
            ci_automaton,
        }
    }

    fn find_next_match_with_rule(&self, bytes: &[u8]) -> Option<(usize, usize, &'static str)> {
        let a = self
            .automaton
            .find(bytes)
            .map(|m| (m.start(), m.end(), SECRET_PREFIX_RULE_IDS[m.pattern()]));
        let b = self.ci_automaton.find(bytes).map(|m| {
            (
                m.start(),
                m.end(),
                CASE_INSENSITIVE_SECRET_RULE_IDS[m.pattern()],
            )
        });
        match (a, b) {
            (Some(ma), Some(mb)) => {
                if ma.0 < mb.0 || (ma.0 == mb.0 && ma.1 >= mb.1) {
                    Some(ma)
                } else {
                    Some(mb)
                }
            }
            (Some(ma), None) => Some(ma),
            (None, Some(mb)) => Some(mb),
            (None, None) => None,
        }
    }

    /// Finds all secret match offsets and rule IDs in `bytes` without retaining plaintext.
    pub fn find_matches(&self, bytes: &[u8]) -> Vec<SecretMatchHit> {
        let mut hits = Vec::new();
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let Some((m_start, m_end, rule_id)) = self.find_next_match_with_rule(&bytes[cursor..])
            else {
                break;
            };
            let abs_start = cursor + m_start;
            let abs_end = cursor + m_end;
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
                hits.push(SecretMatchHit {
                    rule_id,
                    byte_offset: abs_start,
                });
                cursor = end;
                continue;
            }
            hits.push(SecretMatchHit {
                rule_id,
                byte_offset: abs_start,
            });
            if matched.eq_ignore_ascii_case(b"-----BEGIN ") {
                cursor = find_pem_end(bytes, abs_end);
            } else {
                let mut end = abs_end;
                while end < bytes.len() && is_token_byte(bytes[end]) {
                    end += 1;
                }
                cursor = end.max(abs_end);
            }
        }
        hits
    }

    fn find_next_match(&self, bytes: &[u8]) -> Option<(usize, usize)> {
        self.find_next_match_with_rule(bytes)
            .map(|(start, end, _)| (start, end))
    }

    fn scan_raw(&self, bytes: &[u8]) -> ScrubStatus {
        let mut count: u32 = 0;
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let Some((m_start, m_end)) = self.find_next_match(&bytes[cursor..]) else {
                break;
            };
            let abs_start = cursor + m_start;
            let abs_end = cursor + m_end;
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
            if matched.eq_ignore_ascii_case(b"-----BEGIN ") {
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
            let Some((m_start, m_end)) = self.find_next_match(&bytes[cursor..]) else {
                out.push_str(&input[cursor..]);
                break;
            };
            let abs_start = cursor + m_start;
            let abs_end = cursor + m_end;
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

            if matched.eq_ignore_ascii_case(b"-----BEGIN ") {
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
    if matched.eq_ignore_ascii_case(b"srx-rk1-")
        || matched.eq_ignore_ascii_case(b"srx-pqc-sk1:")
        || matched.eq_ignore_ascii_case(b"srx-pqc-wrap1:")
        || matched.eq_ignore_ascii_case(b"srx-secret:")
    {
        return true;
    }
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
    matched.eq_ignore_ascii_case(b"Bearer ") || matched.eq_ignore_ascii_case(b"Bearer\t")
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
        .position(|w| w.eq_ignore_ascii_case(MARKER))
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

/// Maximum byte length allowed for any raw broker reference URI.
pub const MAX_BROKER_REF_BYTES: usize = 512;

/// Error returned when parsing or validating an opaque [`BrokerSecretRef`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct BrokerSecretRefError(pub String);

/// Parsed opaque credential reference resolved strictly inside `srx-proxy --broker-stdin-json`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BrokerSecretRef {
    /// AWS Secrets Manager reference (`aws://<region>/<secret-id>[#<json-key>]`).
    AwsSecretsManager {
        region: String,
        secret_id: String,
        json_key: Option<String>,
    },
    /// 1Password reference (`op://<vault>/<item>/<field>`).
    OnePassword {
        vault: String,
        item: String,
        field: String,
    },
    /// OS Keychain reference (`keychain://<service>/<account>`).
    OsKeychain { service: String, account: String },
}

impl BrokerSecretRef {
    /// Returns a redacted opaque identifier string safe for audit logs and UI cards.
    pub fn redacted_label(&self) -> String {
        match self {
            Self::AwsSecretsManager {
                region,
                secret_id,
                json_key,
            } => match json_key {
                Some(key) => format!("aws://{region}/{secret_id}#{key}"),
                None => format!("aws://{region}/{secret_id}"),
            },
            Self::OnePassword { vault, item, field } => format!("op://{vault}/{item}/{field}"),
            Self::OsKeychain { service, account } => format!("keychain://{service}/{account}"),
        }
    }
}

fn validate_broker_segment(label: &str, seg: &str) -> Result<(), BrokerSecretRefError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.starts_with('-')
        || seg.contains("..")
        || seg.chars().any(|c| {
            c.is_whitespace()
                || srx_proto::is_invisible_or_control(c)
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '<'
                        | '>'
                        | '\\'
                        | '\''
                        | '"'
                        | '?'
                        | '#'
                        | '%'
                        | '*'
                        | '!'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                )
        })
    {
        return Err(BrokerSecretRefError(format!(
            "invalid broker reference {label} segment"
        )));
    }
    Ok(())
}

fn validate_aws_region(region: &str) -> Result<(), BrokerSecretRefError> {
    let bytes = region.as_bytes();
    if !(2..=32).contains(&bytes.len())
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !region.contains('-')
        || region.contains("--")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(BrokerSecretRefError(
            "invalid aws:// broker region identifier".to_owned(),
        ));
    }
    Ok(())
}

/// Parses and validates an opaque `aws://`, `op://`, or `keychain://` credential reference.
///
/// Rejects plaintext secrets, path traversal, shell metacharacters, whitespace, and control chars.
pub fn parse_broker_secret_ref(raw: &str) -> Result<BrokerSecretRef, BrokerSecretRefError> {
    if raw.is_empty() || raw.len() > MAX_BROKER_REF_BYTES {
        return Err(BrokerSecretRefError(
            "broker reference length out of bounds".to_owned(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err(BrokerSecretRefError(
            "broker reference must not contain whitespace or control characters".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    if matches!(
        matcher.scan(raw.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(BrokerSecretRefError(
            "broker reference must not contain a plaintext secret".to_owned(),
        ));
    }

    if let Some(rest) = raw.strip_prefix("aws://") {
        let (path_part, json_key) = match rest.split_once('#') {
            Some((p, k)) => {
                validate_broker_segment("json_key", k)?;
                (p, Some(k.to_owned()))
            }
            None => (rest, None),
        };
        let (region, secret_id) = path_part.split_once('/').ok_or_else(|| {
            BrokerSecretRefError("aws:// broker reference requires <region>/<secret-id>".to_owned())
        })?;
        validate_broker_segment("region", region)?;
        validate_aws_region(region)?;
        if secret_id.is_empty() {
            return Err(BrokerSecretRefError(
                "aws:// broker reference requires non-empty secret-id".to_owned(),
            ));
        }
        for seg in secret_id.split('/') {
            validate_broker_segment("secret_id", seg)?;
        }
        Ok(BrokerSecretRef::AwsSecretsManager {
            region: region.to_owned(),
            secret_id: secret_id.to_owned(),
            json_key,
        })
    } else if let Some(rest) = raw.strip_prefix("op://") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 {
            return Err(BrokerSecretRefError(
                "op:// broker reference requires <vault>/<item>/<field>".to_owned(),
            ));
        }
        validate_broker_segment("vault", parts[0])?;
        validate_broker_segment("item", parts[1])?;
        validate_broker_segment("field", parts[2])?;
        Ok(BrokerSecretRef::OnePassword {
            vault: parts[0].to_owned(),
            item: parts[1].to_owned(),
            field: parts[2].to_owned(),
        })
    } else if let Some(rest) = raw.strip_prefix("keychain://") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 {
            return Err(BrokerSecretRefError(
                "keychain:// broker reference requires <service>/<account>".to_owned(),
            ));
        }
        validate_broker_segment("service", parts[0])?;
        validate_broker_segment("account", parts[1])?;
        Ok(BrokerSecretRef::OsKeychain {
            service: parts[0].to_owned(),
            account: parts[1].to_owned(),
        })
    } else {
        Err(BrokerSecretRefError(
            "unsupported broker reference scheme (expected aws://, op://, or keychain://)"
                .to_owned(),
        ))
    }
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
    fn parse_broker_secret_ref_accepts_canonical_schemes_and_rejects_legacy_or_unsafe() {
        assert_eq!(
            parse_broker_secret_ref("aws://us-east-1/sharbh/gitlab#token"),
            Ok(BrokerSecretRef::AwsSecretsManager {
                region: "us-east-1".to_owned(),
                secret_id: "sharbh/gitlab".to_owned(),
                json_key: Some("token".to_owned()),
            })
        );
        assert_eq!(
            parse_broker_secret_ref("op://Engineering/Linear/api_key"),
            Ok(BrokerSecretRef::OnePassword {
                vault: "Engineering".to_owned(),
                item: "Linear".to_owned(),
                field: "api_key".to_owned(),
            })
        );
        assert_eq!(
            parse_broker_secret_ref("keychain://sharbh/gitea"),
            Ok(BrokerSecretRef::OsKeychain {
                service: "sharbh".to_owned(),
                account: "gitea".to_owned(),
            })
        );
        for bad in [
            "keychain:sharbh/gitea",
            "keychain://svc/ghp_1234567890abcdef",
            "aws://us-east-1/../secret",
            "aws://us-east-1/id\u{3164}name",
            "aws://us-east-1/id\u{FFF9}name",
            "keychain://svc/acct\u{E0001}",
            "op://v/i/f;whoami",
            "keychain://svc/ acct",
            "",
        ] {
            assert!(
                parse_broker_secret_ref(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        let unknown = r#"{"OsKeychain":{"service":"s","account":"a","extra":1}}"#;
        assert!(serde_json::from_str::<BrokerSecretRef>(unknown).is_err());
    }

    #[test]
    fn secret_matcher_scrubs_srx_rk_and_pqc_case_insensitively() {
        let matcher = LinearSecretMatcher::new();
        for sample in [
            "srx-rk1-lower123",
            "sRx-Rk1-Mixed456",
            "embeddedSRX-RK1-token",
            "srx-pqc-sk1:abc123",
            "embeddedSRX-PQC-SK1:abc123",
            "prefixsrx-pqc-wrap1:xyz789",
            "fooS\u{200B}RX-PQC-SK1:abc123",
            "sRx-PqC-wRaP1:xyz789",
        ] {
            assert!(
                matches!(
                    matcher.scan(sample.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ),
                "expected secret match for {sample}"
            );
            let (redacted, count) = matcher.redact(sample);
            assert!(count >= 1, "expected redaction count >= 1 for {sample}");
            assert!(
                redacted.contains(REDACTION_TOKEN),
                "expected redaction for {sample}, got {redacted}"
            );
            assert!(
                !redacted.to_ascii_lowercase().contains("srx-rk1-")
                    && !redacted.to_ascii_lowercase().contains("srx-pqc-sk1:")
                    && !redacted.to_ascii_lowercase().contains("srx-pqc-wrap1:"),
                "leaked prefix in {redacted}"
            );
        }
        let clean = "normal status ok";
        assert_eq!(matcher.scan(clean.as_bytes()), ScrubStatus::Clean);
        assert_eq!(matcher.redact(clean), (clean.to_owned(), 0));
    }

    #[test]
    fn secret_matcher_closes_case_insensitive_pem_bearer_and_srx_secret_bypasses() {
        let matcher = LinearSecretMatcher::new();
        for (sample, leaked) in [
            (
                "-----begin private key-----\nm34pembody\n-----end private key----- tail",
                "m34pembody",
            ),
            (
                "-----BeGiN ec private key-----\nm34mixedpem\n-----EnD ec private key-----",
                "m34mixedpem",
            ),
            ("BeArEr m34bearertok1234", "m34bearertok1234"),
            ("bEaReR\tm34tabbearer5678", "m34tabbearer5678"),
            ("SRX-SECRET:m34srxsecret123", "m34srxsecret123"),
            ("embeddedsrx-secret:m34srxlower456", "m34srxlower456"),
        ] {
            assert!(
                matches!(
                    matcher.scan(sample.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ),
                "expected secret match for {sample:?}"
            );
            assert!(
                !matcher.find_matches(sample.as_bytes()).is_empty(),
                "expected match hit for {sample:?}"
            );
            let (redacted, count) = matcher.redact(sample);
            assert!(count >= 1, "expected redaction for {sample:?}");
            assert!(
                !redacted.contains(leaked),
                "leaked {leaked} in {redacted:?}"
            );
        }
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
