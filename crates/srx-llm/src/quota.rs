//! Rate-limit header parser and bounded quota tracker (`FF-031`).

use crate::{AccountHandle, QuotaWindowKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default upper bound on tracked quota keys in memory.
pub const DEFAULT_MAX_TRACKED_KEYS: usize = 256;
/// Default minimum request count before a pause or fallback.
pub const DEFAULT_MIN_REMAINING_REQUESTS: u64 = 2;
/// Default minimum token count before a pause or fallback.
pub const DEFAULT_MIN_REMAINING_TOKENS: u64 = 4_096;
/// Default low-quota threshold in basis points (`500` = `5.00%`).
pub const DEFAULT_LOW_RATIO_BPS: u16 = 500;
/// Default maximum pause in milliseconds before fallback.
pub const DEFAULT_MAX_PAUSE_MS: u64 = 15_000;
/// Maximum parsed reset duration (`24 h`) to reject hostile headers.
pub const MAX_PARSED_DURATION_MS: u64 = 86_400_000;
/// Maximum rolling subscription quota window (`31 d`) for `QuotaPack` tiers (`ADR-0014`).
pub const MAX_QUOTA_WINDOW_MS: u64 = 31 * 86_400_000;
/// Fallback reset window (`60 s`) when `remaining` arrives without a reset header.
pub const DEFAULT_FALLBACK_RESET_MS: u64 = 60_000;
/// Maximum byte length of one quota key.
pub const MAX_QUOTA_KEY_BYTES: usize = 128;
/// Maximum byte length of one rate-limit header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 64;

/// Parsed rate-limit headers for standard and Anthropic responses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitHeaders {
    pub retry_after_ms: Option<u64>,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub reset_requests_ms: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_tokens_ms: Option<u64>,
    #[serde(default)]
    pub quota_reset_ms: Option<u64>,
    #[serde(default)]
    pub limit_kind: Option<QuotaWindowKind>,
}

/// Point-in-time quota record stored inside [`QuotaTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub key: String,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub retry_after_until_ns: Option<i64>,
    pub reset_requests_at_ns: Option<i64>,
    pub reset_tokens_at_ns: Option<i64>,
    pub updated_at_ns: i64,
}

/// Summary quota window that matches `specs/agent.md` §6.1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub provider_id: String,
    pub remaining_requests: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_credits: Option<u64>,
    pub reset_at_ns: i64,
}

/// Policy thresholds for `Pause` and `Fallback` quota decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaPolicy {
    pub min_remaining_requests: u64,
    pub min_remaining_tokens: u64,
    pub low_ratio_bps: u16,
    pub max_pause_ms: u64,
    pub max_tracked_keys: usize,
}

impl Default for QuotaPolicy {
    fn default() -> Self {
        Self {
            min_remaining_requests: DEFAULT_MIN_REMAINING_REQUESTS,
            min_remaining_tokens: DEFAULT_MIN_REMAINING_TOKENS,
            low_ratio_bps: DEFAULT_LOW_RATIO_BPS,
            max_pause_ms: DEFAULT_MAX_PAUSE_MS,
            max_tracked_keys: DEFAULT_MAX_TRACKED_KEYS,
        }
    }
}

/// Router action returned by [`QuotaTracker::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuotaDecision {
    Allow,
    Pause {
        wait_ms: u64,
        reason: String,
    },
    Fallback {
        wait_ms: Option<u64>,
        reason: String,
    },
}

/// Returns an opaque quota key that domain-separates `provider` and hashes `account.0`.
pub fn quota_key(provider: &str, account: &AccountHandle) -> String {
    let prefix: String = provider
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != ':')
        .take(MAX_QUOTA_KEY_BYTES.saturating_sub(17))
        .collect();
    let label = if prefix.is_empty() {
        "provider"
    } else {
        prefix.as_str()
    };
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update(account.0.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..8] {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    format!("{label}:{hex}")
}

/// Parses durations (`500ms`, `1m30s`, `1.5s`, `1d`) or seconds with integer math.
pub fn parse_duration_ms(raw: &str) -> Option<u64> {
    parse_duration_ms_capped(raw, MAX_PARSED_DURATION_MS)
}

/// Parses rolling quota window durations up to [`MAX_QUOTA_WINDOW_MS`] (`31 d`).
pub fn parse_quota_window_ms(raw: &str) -> Option<u64> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES || s.starts_with('-') || s.starts_with('+')
    {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let val: u128 = s.parse().ok()?;
        let ms = if val >= 1_000_000_000_000 {
            val
        } else {
            val.saturating_mul(1_000)
        };
        return Some(ms.min(u128::from(MAX_QUOTA_WINDOW_MS)) as u64);
    }
    parse_duration_ms_capped(s, MAX_QUOTA_WINDOW_MS)
}

/// Parses `x-srx-limit-kind` strings into [`QuotaWindowKind`].
pub fn parse_limit_kind(raw: &str) -> Option<QuotaWindowKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "burst" => Some(QuotaWindowKind::Burst),
        "rolling_5h" | "5h" => Some(QuotaWindowKind::Rolling5h),
        "rolling_7d" | "7d" => Some(QuotaWindowKind::Rolling7d),
        "rolling_30d" | "30d" => Some(QuotaWindowKind::Rolling30d),
        _ => None,
    }
}

fn has_unsafe_quota_char(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{17B4}'..='\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

fn parse_duration_ms_capped(raw: &str, cap_ms: u64) -> Option<u64> {
    if has_unsafe_quota_char(raw) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    if s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total_ms: u128 = 0;
    let mut saw_part = false;

    while idx < bytes.len() {
        let int_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == int_start {
            return None;
        }
        let int_part: u128 = s[int_start..idx].parse().ok()?;

        let mut frac_val: u128 = 0;
        let mut frac_scale: u128 = 1;
        if idx < bytes.len() && bytes[idx] == b'.' {
            idx += 1;
            let frac_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                if frac_scale < 1_000 {
                    frac_val = frac_val
                        .checked_mul(10)?
                        .checked_add(u128::from(bytes[idx] - b'0'))?;
                    frac_scale *= 10;
                }
                idx += 1;
            }
            if idx == frac_start {
                return None;
            }
        }

        let unit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let factor_ms: u128 = if unit.is_empty() {
            if idx != bytes.len() || saw_part {
                return None;
            }
            1_000
        } else if unit.eq_ignore_ascii_case("ms") {
            1
        } else if unit.eq_ignore_ascii_case("s") {
            1_000
        } else if unit.eq_ignore_ascii_case("m") {
            60_000
        } else if unit.eq_ignore_ascii_case("h") {
            3_600_000
        } else if unit.eq_ignore_ascii_case("d") {
            86_400_000
        } else {
            return None;
        };

        let part_ms = int_part
            .saturating_mul(factor_ms)
            .saturating_add(frac_val.saturating_mul(factor_ms) / frac_scale);
        total_ms = total_ms.saturating_add(part_ms);
        saw_part = true;
    }

    if !saw_part {
        return None;
    }
    Some(total_ms.min(u128::from(cap_ms)) as u64)
}

/// Parses RFC 3339 UTC timestamps, IMF-fixdate HTTP-dates, Unix epoch values, or relative durations.
pub fn parse_reset_delay_ms(raw: &str, now_ns: i64) -> Option<u64> {
    if has_unsafe_quota_char(raw) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    if s.starts_with('-') || s.starts_with('+') {
        return None;
    }

    if let Some(target_ms) = parse_rfc3339_utc_ms(s) {
        return Some(delta_ms_from_epoch_ms(target_ms, now_ns));
    }
    if let Some(target_ms) = parse_http_date_ms(s) {
        return Some(delta_ms_from_epoch_ms(target_ms, now_ns));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let val: u128 = s.parse().ok()?;
        if val >= 1_000_000_000_000 {
            let capped = i128::try_from(val).unwrap_or(i128::MAX);
            return Some(delta_ms_from_epoch_ms(capped, now_ns));
        }
        if val >= 1_000_000_000 {
            let ms = i128::try_from(val.saturating_mul(1_000)).unwrap_or(i128::MAX);
            return Some(delta_ms_from_epoch_ms(ms, now_ns));
        }
    }
    parse_duration_ms(s)
}

fn delta_ms_from_epoch_ms(target_ms: i128, now_ns: i64) -> u64 {
    let now_ms = i128::from(now_ns) / 1_000_000;
    let delta = target_ms.saturating_sub(now_ms);
    if delta <= 0 {
        0
    } else {
        delta.min(i128::from(MAX_PARSED_DURATION_MS)) as u64
    }
}

/// Howard Hinnant's civil-to-days conversion (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn is_valid_civil_date(year: i64, month: u32, day: u32) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

fn parse_digits(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn parse_retry_after_header_ms(raw: &str, now_ns: i64) -> Option<u64> {
    if has_unsafe_quota_char(raw) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES || s.starts_with('-') || s.starts_with('+')
    {
        return None;
    }
    // RFC 9110: integer Retry-After is always relative delay-seconds, never Unix epoch.
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u128 = s.parse().ok().unwrap_or(u128::MAX);
        return Some(
            secs.saturating_mul(1_000)
                .min(u128::from(MAX_PARSED_DURATION_MS)) as u64,
        );
    }
    if let Some(target_ms) = parse_http_date_ms(s) {
        return Some(delta_ms_from_epoch_ms(target_ms, now_ns));
    }
    parse_duration_ms(s)
}

fn parse_rfc3339_utc_ms(s: &str) -> Option<i128> {
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = parse_digits(&s[0..4])? as i64;
    let month = parse_digits(&s[5..7])?;
    let day = parse_digits(&s[8..10])?;
    let hour = parse_digits(&s[11..13])?;
    let minute = parse_digits(&s[14..16])?;
    let second = parse_digits(&s[17..19])?;
    if !is_valid_civil_date(year, month, day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut rest = &s[19..];
    let mut millis: i128 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let mut frac_len = 0usize;
        for ch in after_dot.bytes() {
            if ch.is_ascii_digit() {
                frac_len += 1;
            } else {
                break;
            }
        }
        if frac_len == 0 {
            return None;
        }
        let frac = &after_dot[..frac_len];
        let mut scale: i128 = 1;
        let mut acc: i128 = 0;
        for ch in frac.bytes().take(3) {
            acc = acc * 10 + i128::from(ch - b'0');
            scale *= 10;
        }
        millis = acc * (1_000 / scale);
        rest = &after_dot[frac_len..];
    }
    if rest != "Z" && rest != "z" && rest != "+00:00" {
        return None;
    }
    let days = i128::from(days_from_civil(year, month, day));
    let secs =
        days * 86_400 + i128::from(hour) * 3_600 + i128::from(minute) * 60 + i128::from(second);
    Some(secs * 1_000 + millis)
}

fn parse_month_abbrev(m: &str) -> Option<u32> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_http_date_ms(s: &str) -> Option<i128> {
    // IMF-fixdate: "Sun, 20 Dec 2026 19:00:30 GMT"
    if !s.is_ascii() {
        return None;
    }
    let after_comma = s.split_once(", ")?.1;
    let parts: Vec<&str> = after_comma.split(' ').collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }
    let day = parse_digits(parts[0])?;
    let month = parse_month_abbrev(parts[1])?;
    let year: i64 = parse_digits(parts[2])? as i64;
    let hms: Vec<&str> = parts[3].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour = parse_digits(hms[0])?;
    let minute = parse_digits(hms[1])?;
    let second = parse_digits(hms[2])?;
    if !is_valid_civil_date(year, month, day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = i128::from(days_from_civil(year, month, day));
    let secs =
        days * 86_400 + i128::from(hour) * 3_600 + i128::from(minute) * 60 + i128::from(second);
    Some(secs * 1_000)
}

fn parse_u64_header(raw: &str) -> Option<u64> {
    if has_unsafe_quota_char(raw) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_retry_after_ms_value(raw: &str) -> Option<u64> {
    if has_unsafe_quota_char(raw) {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_HEADER_VALUE_BYTES || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: u64 = s.parse().ok()?;
    Some(val.min(MAX_PARSED_DURATION_MS))
}

impl RateLimitHeaders {
    /// Returns `true` when all rate-limit header fields are `None`.
    pub fn is_empty(&self) -> bool {
        self.retry_after_ms.is_none()
            && self.limit_requests.is_none()
            && self.remaining_requests.is_none()
            && self.reset_requests_ms.is_none()
            && self.limit_tokens.is_none()
            && self.remaining_tokens.is_none()
            && self.reset_tokens_ms.is_none()
            && self.quota_reset_ms.is_none()
            && self.limit_kind.is_none()
    }

    /// Parses rate-limit metadata from `(name, value)` header pairs.
    pub fn from_headers(headers: &[(String, String)], now_ns: i64) -> Self {
        Self::from_pairs(
            headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            now_ns,
        )
    }

    /// Parses rate-limit metadata from HTTP header lines (`Name: Value`).
    pub fn from_http_lines<'a>(lines: impl IntoIterator<Item = &'a str>, now_ns: i64) -> Self {
        Self::from_pairs(
            lines.into_iter().filter_map(|line| line.split_once(':')),
            now_ns,
        )
    }

    fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>, now_ns: i64) -> Self {
        let mut out = Self::default();
        let mut retry_ms_precise: Option<u64> = None;
        let mut retry_after_std: Option<u64> = None;
        let mut lim_req_primary: Option<u64> = None;
        let mut lim_req_fallback: Option<u64> = None;
        let mut rem_req_primary: Option<u64> = None;
        let mut rem_req_fallback: Option<u64> = None;
        let mut rst_req_primary: Option<u64> = None;
        let mut rst_req_fallback: Option<u64> = None;
        let mut lim_tok_primary: Option<u64> = None;
        let mut lim_tok_fallback: Option<u64> = None;
        let mut rem_tok_primary: Option<u64> = None;
        let mut rem_tok_fallback: Option<u64> = None;
        let mut rst_tok_primary: Option<u64> = None;
        let mut rst_tok_fallback: Option<u64> = None;

        for (raw_name, raw_val) in pairs {
            if raw_val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                continue;
            }
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.is_empty() || val.is_empty() || val.len() > MAX_HEADER_VALUE_BYTES {
                continue;
            }
            if name.eq_ignore_ascii_case("retry-after-ms")
                || name.eq_ignore_ascii_case("x-retry-after-ms")
            {
                if let Some(ms) = parse_retry_after_ms_value(val) {
                    retry_ms_precise = Some(retry_ms_precise.map_or(ms, |prev| prev.max(ms)));
                }
            } else if name.eq_ignore_ascii_case("retry-after") {
                if let Some(ms) = parse_retry_after_header_ms(val, now_ns) {
                    retry_after_std = Some(retry_after_std.map_or(ms, |prev| prev.max(ms)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-limit-requests")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-requests-limit")
            {
                if let Some(v) = parse_u64_header(val) {
                    lim_req_primary = Some(lim_req_primary.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-limit") {
                if let Some(v) = parse_u64_header(val) {
                    lim_req_fallback = Some(lim_req_fallback.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-remaining-requests")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-requests-remaining")
            {
                if let Some(v) = parse_u64_header(val) {
                    rem_req_primary = Some(rem_req_primary.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-remaining") {
                if let Some(v) = parse_u64_header(val) {
                    rem_req_fallback = Some(rem_req_fallback.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-reset-requests")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-requests-reset")
            {
                if let Some(v) = parse_reset_delay_ms(val, now_ns) {
                    rst_req_primary = Some(rst_req_primary.map_or(v, |prev| prev.max(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-reset") {
                if let Some(v) = parse_reset_delay_ms(val, now_ns) {
                    rst_req_fallback = Some(rst_req_fallback.map_or(v, |prev| prev.max(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-limit-tokens")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-tokens-limit")
            {
                if let Some(v) = parse_u64_header(val) {
                    lim_tok_primary = Some(lim_tok_primary.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("anthropic-ratelimit-input-tokens-limit") {
                if let Some(v) = parse_u64_header(val) {
                    lim_tok_fallback = Some(lim_tok_fallback.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-remaining-tokens")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-tokens-remaining")
            {
                if let Some(v) = parse_u64_header(val) {
                    rem_tok_primary = Some(rem_tok_primary.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("anthropic-ratelimit-input-tokens-remaining") {
                if let Some(v) = parse_u64_header(val) {
                    rem_tok_fallback = Some(rem_tok_fallback.map_or(v, |prev| prev.min(v)));
                }
            } else if name.eq_ignore_ascii_case("x-ratelimit-reset-tokens")
                || name.eq_ignore_ascii_case("anthropic-ratelimit-tokens-reset")
            {
                if let Some(v) = parse_reset_delay_ms(val, now_ns) {
                    rst_tok_primary = Some(rst_tok_primary.map_or(v, |prev| prev.max(v)));
                }
            } else if name.eq_ignore_ascii_case("anthropic-ratelimit-input-tokens-reset")
                && let Some(v) = parse_reset_delay_ms(val, now_ns)
            {
                rst_tok_fallback = Some(rst_tok_fallback.map_or(v, |prev| prev.max(v)));
            } else if name.eq_ignore_ascii_case("x-srx-quota-reset-ms") {
                if let Some(v) = parse_u64_header(val) {
                    let clamped = v.min(MAX_QUOTA_WINDOW_MS);
                    out.quota_reset_ms =
                        Some(out.quota_reset_ms.map_or(clamped, |p| p.max(clamped)));
                }
            } else if name.eq_ignore_ascii_case("x-srx-limit-kind") {
                if let Some(kind) = parse_limit_kind(val) {
                    out.limit_kind = Some(kind);
                }
            } else if name.eq_ignore_ascii_case("ratelimit-reset")
                && let Some(v) = parse_quota_window_ms(val)
            {
                out.quota_reset_ms = Some(out.quota_reset_ms.map_or(v, |p| p.max(v)));
            }
        }

        out.retry_after_ms = match (retry_ms_precise, retry_after_std) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        out.limit_requests = lim_req_primary.or(lim_req_fallback);
        out.remaining_requests = match (rem_req_primary, rem_req_fallback) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        out.reset_requests_ms = match (rst_req_primary, rst_req_fallback) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        out.limit_tokens = lim_tok_primary.or(lim_tok_fallback);
        out.remaining_tokens = match (rem_tok_primary, rem_tok_fallback) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        out.reset_tokens_ms = match (rst_tok_primary, rst_tok_fallback) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        out
    }
}

/// Bounded in-memory tracker for standard `Retry-After` and `x-ratelimit-*` headers (`FF-031`).
pub struct QuotaTracker {
    entries: Mutex<BTreeMap<String, QuotaSnapshot>>,
    policy: QuotaPolicy,
    now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Default for QuotaTracker {
    fn default() -> Self {
        Self::new(QuotaPolicy::default())
    }
}

impl fmt::Debug for QuotaTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().unwrap_or_else(|e| e.into_inner()).len();
        f.debug_struct("QuotaTracker")
            .field("policy", &self.policy)
            .field("tracked_keys", &count)
            .finish()
    }
}

impl QuotaTracker {
    /// Creates a quota tracker with the system clock.
    pub fn new(policy: QuotaPolicy) -> Self {
        Self::with_clock(policy, Arc::new(system_now_ns))
    }

    /// Creates a quota tracker with an injectable clock for deterministic tests.
    pub fn with_clock(policy: QuotaPolicy, now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            policy,
            now_ns_fn,
        }
    }

    /// Returns the active [`QuotaPolicy`].
    pub fn policy(&self) -> QuotaPolicy {
        self.policy
    }

    pub(crate) fn now_ns(&self) -> i64 {
        (self.now_ns_fn)()
    }

    /// Records parsed rate-limit headers at the current tracker time.
    pub fn record(&self, key: &str, headers: &RateLimitHeaders) {
        self.record_at(key, headers, self.now_ns());
    }

    /// Records parsed rate-limit headers at explicit timestamp `now_ns`.
    pub fn record_at(&self, key: &str, headers: &RateLimitHeaders, now_ns: i64) {
        let trimmed = key.trim();
        if headers.is_empty()
            || trimmed.is_empty()
            || trimmed.len() > MAX_QUOTA_KEY_BYTES
            || has_unsafe_quota_char(key)
        {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.policy.max_tracked_keys.max(1);
        if !entries.contains_key(trimmed) {
            if entries.len() >= cap {
                entries.retain(|_, snap| {
                    expire_windows(snap, now_ns);
                    has_active_window(snap, now_ns)
                });
            }
            while entries.len() >= cap {
                let oldest = entries
                    .iter()
                    .min_by_key(|(k, snap)| (snap.updated_at_ns, k.as_str()))
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest else {
                    break;
                };
                entries.remove(&evict_key);
            }
        }

        let mut snap = entries.remove(trimmed).unwrap_or(QuotaSnapshot {
            key: trimmed.to_owned(),
            limit_requests: None,
            remaining_requests: None,
            limit_tokens: None,
            remaining_tokens: None,
            retry_after_until_ns: None,
            reset_requests_at_ns: None,
            reset_tokens_at_ns: None,
            updated_at_ns: now_ns,
        });
        expire_windows(&mut snap, now_ns);

        if let Some(ms) = headers.retry_after_ms {
            let until = add_ms_to_ns(now_ns, ms);
            snap.retry_after_until_ns = Some(
                snap.retry_after_until_ns
                    .map_or(until, |prev| prev.max(until)),
            );
        }
        if let Some(lim) = headers.limit_requests {
            snap.limit_requests = Some(lim);
        }
        if let Some(rem) = headers.remaining_requests {
            snap.remaining_requests = Some(rem);
            if headers.reset_requests_ms.is_none() && snap.reset_requests_at_ns.is_none() {
                snap.reset_requests_at_ns = Some(add_ms_to_ns(now_ns, DEFAULT_FALLBACK_RESET_MS));
            }
        }
        if let Some(ms) = headers.reset_requests_ms {
            snap.reset_requests_at_ns = Some(add_ms_to_ns(now_ns, ms));
        }
        if let Some(lim) = headers.limit_tokens {
            snap.limit_tokens = Some(lim);
        }
        if let Some(rem) = headers.remaining_tokens {
            snap.remaining_tokens = Some(rem);
            if headers.reset_tokens_ms.is_none() && snap.reset_tokens_at_ns.is_none() {
                snap.reset_tokens_at_ns = Some(add_ms_to_ns(now_ns, DEFAULT_FALLBACK_RESET_MS));
            }
        }
        if let Some(ms) = headers.reset_tokens_ms {
            snap.reset_tokens_at_ns = Some(add_ms_to_ns(now_ns, ms));
        }
        snap.updated_at_ns = now_ns;
        entries.insert(trimmed.to_owned(), snap);
    }

    /// Parses and records raw `(name, value)` headers at the tracker time.
    pub fn record_headers(&self, key: &str, headers: &[(String, String)]) {
        let now_ns = self.now_ns();
        self.record_headers_at(key, headers, now_ns);
    }

    /// Parses and records raw `(name, value)` headers at explicit timestamp `now_ns`.
    pub fn record_headers_at(&self, key: &str, headers: &[(String, String)], now_ns: i64) {
        let parsed = RateLimitHeaders::from_headers(headers, now_ns);
        self.record_at(key, &parsed, now_ns);
    }

    /// Records a standalone `Retry-After` cooldown window.
    pub fn record_retry_after(&self, key: &str, retry_after_ms: u64) {
        let parsed = RateLimitHeaders {
            retry_after_ms: Some(retry_after_ms.min(MAX_PARSED_DURATION_MS)),
            ..RateLimitHeaders::default()
        };
        self.record(key, &parsed);
    }

    /// Returns the stored [`QuotaSnapshot`] for `key`, expiring elapsed windows first.
    pub fn snapshot(&self, key: &str) -> Option<QuotaSnapshot> {
        let now_ns = self.now_ns();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let snap = entries.get_mut(key)?;
        expire_windows(snap, now_ns);
        Some(snap.clone())
    }

    /// Returns a `specs/agent.md` §6.1 [`QuotaWindow`] summary for `key`, if present.
    pub fn quota_window(&self, key: &str) -> Option<QuotaWindow> {
        let snap = self.snapshot(key)?;
        let provider_id = snap
            .key
            .split_once(':')
            .map_or_else(|| snap.key.clone(), |(p, _)| p.to_owned());
        let reset_at_ns = [
            snap.retry_after_until_ns,
            snap.reset_requests_at_ns,
            snap.reset_tokens_at_ns,
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(snap.updated_at_ns);
        Some(QuotaWindow {
            provider_id,
            remaining_requests: snap.remaining_requests,
            remaining_tokens: snap.remaining_tokens,
            reset_credits: None,
            reset_at_ns,
        })
    }

    /// Returns all tracked snapshots sorted by key after expiring elapsed windows.
    pub fn snapshots(&self) -> Vec<QuotaSnapshot> {
        let now_ns = self.now_ns();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for snap in entries.values_mut() {
            expire_windows(snap, now_ns);
        }
        entries.values().cloned().collect()
    }

    /// Evaluates if callers can send, pause, or fail over.
    pub fn evaluate(&self, key: &str) -> QuotaDecision {
        let now_ns = self.now_ns();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(snap) = entries.get_mut(key) else {
            return QuotaDecision::Allow;
        };
        expire_windows(snap, now_ns);

        if let Some(until_ns) = snap.retry_after_until_ns
            && until_ns > now_ns
        {
            let wait_ms = ceil_ns_to_ms(until_ns.saturating_sub(now_ns));
            return if wait_ms <= self.policy.max_pause_ms {
                QuotaDecision::Pause {
                    wait_ms,
                    reason: "retry-after active".to_owned(),
                }
            } else {
                QuotaDecision::Fallback {
                    wait_ms: Some(wait_ms),
                    reason: "retry-after exceeds max pause".to_owned(),
                }
            };
        }

        let req_low = snap.remaining_requests.is_some_and(|rem| {
            is_low(
                rem,
                snap.limit_requests,
                self.policy.min_remaining_requests,
                self.policy.low_ratio_bps,
            )
        });
        let tok_low = snap.remaining_tokens.is_some_and(|rem| {
            is_low(
                rem,
                snap.limit_tokens,
                self.policy.min_remaining_tokens,
                self.policy.low_ratio_bps,
            )
        });
        if !req_low && !tok_low {
            return QuotaDecision::Allow;
        }

        let req_wait = if req_low {
            snap.reset_requests_at_ns
                .filter(|&t| t > now_ns)
                .map(|t| ceil_ns_to_ms(t.saturating_sub(now_ns)))
        } else {
            None
        };
        let tok_wait = if tok_low {
            snap.reset_tokens_at_ns
                .filter(|&t| t > now_ns)
                .map(|t| ceil_ns_to_ms(t.saturating_sub(now_ns)))
        } else {
            None
        };
        let wait_ms = [req_wait, tok_wait].into_iter().flatten().max();
        let reason = match (req_low, tok_low) {
            (true, true) => "low request and token quota".to_owned(),
            (true, false) => "low request quota".to_owned(),
            (false, true) => "low token quota".to_owned(),
            (false, false) => unreachable!(),
        };

        if let Some(w) = wait_ms
            && w <= self.policy.max_pause_ms
        {
            QuotaDecision::Pause { wait_ms: w, reason }
        } else {
            QuotaDecision::Fallback { wait_ms, reason }
        }
    }

    /// Removes one tracked quota key and returns `true` when it existed.
    pub fn clear(&self, key: &str) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.remove(key).is_some()
    }

    /// Returns the number of tracked quota entries.
    pub fn len(&self) -> usize {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.len()
    }

    /// Returns `true` when the tracker has no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn has_active_window(snap: &QuotaSnapshot, now_ns: i64) -> bool {
    snap.retry_after_until_ns.is_some_and(|t| t > now_ns)
        || snap.reset_requests_at_ns.is_some_and(|t| t > now_ns)
        || snap.reset_tokens_at_ns.is_some_and(|t| t > now_ns)
        || snap.remaining_requests.is_some()
        || snap.remaining_tokens.is_some()
}

fn expire_windows(snap: &mut QuotaSnapshot, now_ns: i64) {
    if snap.retry_after_until_ns.is_some_and(|t| t <= now_ns) {
        snap.retry_after_until_ns = None;
    }
    if snap.reset_requests_at_ns.is_some_and(|t| t <= now_ns) {
        snap.reset_requests_at_ns = None;
        snap.remaining_requests = None;
    }
    if snap.reset_tokens_at_ns.is_some_and(|t| t <= now_ns) {
        snap.reset_tokens_at_ns = None;
        snap.remaining_tokens = None;
    }
}

fn is_low(remaining: u64, limit: Option<u64>, min_abs: u64, low_ratio_bps: u16) -> bool {
    if remaining == 0 {
        return true;
    }
    if let Some(lim) = limit
        && lim > 0
    {
        let ratio_low =
            u128::from(remaining) * 10_000 <= u128::from(lim) * u128::from(low_ratio_bps);
        let effective_abs = min_abs.min(lim.saturating_sub(1));
        return remaining <= effective_abs || ratio_low;
    }
    remaining <= min_abs
}

fn add_ms_to_ns(now_ns: i64, ms: u64) -> i64 {
    let clamped_ms = ms.min(MAX_PARSED_DURATION_MS);
    let delta_ns = i64::try_from(clamped_ms)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000_000);
    now_ns.saturating_add(delta_ns)
}

fn ceil_ns_to_ms(delta_ns: i64) -> u64 {
    if delta_ns <= 0 {
        return 0;
    }
    let ns = delta_ns as u128;
    ns.div_ceil(1_000_000).min(u128::from(u64::MAX)) as u64
}

pub(crate) fn system_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod quota_hardening_tests {
    use super::*;

    #[test]
    fn quota_parsers_and_tracker_reject_crlf_c1_bidi_and_unicode_tags() {
        assert_eq!(parse_u64_header("42\r\n"), None);
        assert_eq!(parse_u64_header("42\u{0085}"), None);
        assert_eq!(parse_retry_after_ms_value("100\n"), None);
        assert_eq!(parse_duration_ms("5s\u{E0061}"), None);
        assert_eq!(parse_reset_delay_ms("10s\u{202E}", 1_000_000_000), None);
        assert_eq!(parse_u64_header(" 42 "), Some(42));

        let tracker = QuotaTracker::new(QuotaPolicy::default());
        let headers = RateLimitHeaders {
            remaining_requests: Some(5),
            ..Default::default()
        };
        tracker.record_at("openai:acct\u{E0061}", &headers, 1_000_000_000);
        tracker.record_at("openai:acct\n", &headers, 1_000_000_000);
        assert!(tracker.is_empty());
    }
}
