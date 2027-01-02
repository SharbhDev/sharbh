//! Opt-in read-only offline usage rollup scanner (`v1.2`, `design/autodetect.md`).
//!
//! Scans local Claude Code (`~/.claude/projects`), Codex CLI (`~/.codex/sessions`),
//! Gemini CLI (`~/.gemini/tmp/*/chats/session-*.json`), and OpenCode (`storage/message/*.json`)
//! strictly when `[host_discovery].allow_session_usage_scan = true`. Extracts numeric token counts,
//! sanitized model names, and coarse epoch-ms timestamps only. Never reads prompt text, auth tokens,
//! or cookies, never follows symlinks, and never sends outbound network packets.

use crate::HostDiscoveryConfig;
use crate::discovery::{MetadataStat, ProbeFileSkip};
use srx_proto::{
    HostUsageRollupResp, MAX_USAGE_MODEL_NAME_BYTES, MAX_USAGE_ROLLUP_MODELS,
    MAX_USAGE_ROLLUP_PROVIDERS, OfflineModelUsageDto, OfflineProviderRollupDto, UsageAccuracy,
    sanitize_discovery_text,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Maximum `.jsonl` files tracked per CLI provider root.
pub const MAX_ROLLUP_FILES_PER_PROVIDER: usize = 256;
/// Maximum directory recursion depth beneath each provider log root.
pub const MAX_ROLLUP_DIR_DEPTH: usize = 4;
/// Maximum bytes read across all files during one incremental scan (`16 MiB`).
pub const MAX_ROLLUP_BYTES_PER_SCAN: usize = 16 * 1024 * 1024;
/// Maximum byte length parsed for one JSONL line (`256 KiB`).
pub const MAX_ROLLUP_LINE_BYTES: usize = 256 * 1024;
/// Maximum byte length read for one whole-JSON session/message file (`2 MiB`).
pub const MAX_ROLLUP_JSON_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum messages parsed inside one Gemini CLI session JSON file.
const MAX_GEMINI_MESSAGES_PER_FILE: usize = 4096;
/// Maximum active deduplication message IDs kept per Claude JSONL file.
pub const MAX_DEDUP_IDS_PER_FILE: usize = 2048;

const DAY_MS: i64 = 86_400_000;
const MAX_DIR_ENTRIES_PER_LEVEL: usize = 256;
const UNKNOWN_MODEL: &str = "unknown";

/// Lightweight regular-file metadata returned without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollupFileMeta {
    pub len: u64,
    pub modified_ms: i64,
}

/// Injectable filesystem trait for hermetic offline usage-rollup tests.
pub trait UsageRollupFs: Send + Sync {
    fn home_dir(&self) -> Option<PathBuf>;
    fn env_var_value(&self, key: &str) -> Option<String>;
    fn stat_regular_nofollow(&self, path: &Path) -> Result<Option<RollupFileMeta>, ProbeFileSkip>;
    fn list_dir_entries_safe(
        &self,
        dir: &Path,
        max_entries: usize,
    ) -> (Vec<(PathBuf, MetadataStat)>, u16);
    fn read_range_nofollow(
        &self,
        path: &Path,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProbeFileSkip>;
    fn now_epoch_ms(&self) -> i64;
}

/// Native OS implementation backed by `symlink_metadata` and `srx_sys::open_regular_read_nofollow_if_exists`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeUsageRollupFs;

fn classify_symlink_meta(path: &Path) -> (MetadataStat, Option<RollupFileMeta>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (MetadataStat::Missing, None);
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return (MetadataStat::Symlink, None);
    }
    if ft.is_dir() {
        return (MetadataStat::Directory, None);
    }
    if !ft.is_file() {
        return (MetadataStat::Other, None);
    }
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    (
        MetadataStat::RegularFile,
        Some(RollupFileMeta {
            len: meta.len(),
            modified_ms,
        }),
    )
}

impl UsageRollupFs for NativeUsageRollupFs {
    fn home_dir(&self) -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("HOME").map(PathBuf::from)
        }
    }

    fn env_var_value(&self, key: &str) -> Option<String> {
        let val = std::env::var(key).ok()?;
        let trimmed = val.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn stat_regular_nofollow(&self, path: &Path) -> Result<Option<RollupFileMeta>, ProbeFileSkip> {
        match classify_symlink_meta(path) {
            (MetadataStat::Missing, _) => Ok(None),
            (MetadataStat::RegularFile, Some(meta)) => Ok(Some(meta)),
            (MetadataStat::Symlink | MetadataStat::Directory | MetadataStat::Other, _) => {
                Err(ProbeFileSkip::SymlinkOrSpecial)
            }
            (MetadataStat::RegularFile, None) => Err(ProbeFileSkip::IoError),
        }
    }

    fn list_dir_entries_safe(
        &self,
        dir: &Path,
        max_entries: usize,
    ) -> (Vec<(PathBuf, MetadataStat)>, u16) {
        let (dir_kind, _) = classify_symlink_meta(dir);
        if dir_kind != MetadataStat::Directory {
            let skips = u16::from(dir_kind == MetadataStat::Symlink);
            return (Vec::new(), skips);
        }
        let Ok(iter) = std::fs::read_dir(dir) else {
            return (Vec::new(), 0);
        };
        let mut out = Vec::new();
        let mut skips = 0u16;
        for entry in iter.take(max_entries).flatten() {
            let path = entry.path();
            let (kind, _) = classify_symlink_meta(&path);
            if kind == MetadataStat::Symlink {
                skips = skips.saturating_add(1);
                continue;
            }
            out.push((path, kind));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        (out, skips)
    }

    fn read_range_nofollow(
        &self,
        path: &Path,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProbeFileSkip> {
        if max_bytes == 0 {
            return Ok(Vec::new());
        }
        let opened = srx_sys::open_regular_read_nofollow_if_exists(path).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("symlink") || msg.contains("not a regular file") {
                ProbeFileSkip::SymlinkOrSpecial
            } else {
                ProbeFileSkip::IoError
            }
        })?;
        let Some(mut file) = opened else {
            return Err(ProbeFileSkip::NotFound);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ProbeFileSkip::IoError)?;
        let mut buf = Vec::new();
        let take = u64::try_from(max_bytes).unwrap_or(MAX_ROLLUP_BYTES_PER_SCAN as u64);
        file.take(take)
            .read_to_end(&mut buf)
            .map_err(|_| ProbeFileSkip::IoError)?;
        Ok(buf)
    }

    fn now_epoch_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }
}

/// Converts a proleptic Gregorian date to Unix days (Howard Hinnant algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`) into Unix epoch ms.
#[must_use]
pub fn parse_rfc3339_epoch_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
    {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = i64::from(parse_ascii_digits(&b[0..4])?);
    let month = parse_ascii_digits(&b[5..7])?;
    let day = parse_ascii_digits(&b[8..10])?;
    let hour = parse_ascii_digits(&b[11..13])?;
    let minute = parse_ascii_digits(&b[14..16])?;
    let second = parse_ascii_digits(&b[17..19])?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut idx = 19usize;
    let mut millis = 0i64;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac = &b[frac_start..idx];
        let mut scale = 100i64;
        for &digit in frac.iter().take(3) {
            millis += i64::from(digit - b'0') * scale;
            scale /= 10;
        }
    }

    let tz_offset_secs = match b.get(idx)? {
        b'Z' | b'z' if idx + 1 == b.len() => 0i64,
        sign @ (b'+' | b'-') if idx + 6 == b.len() && b[idx + 3] == b':' => {
            let tz_h = parse_ascii_digits(&b[idx + 1..idx + 3])?;
            let tz_m = parse_ascii_digits(&b[idx + 4..idx + 6])?;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let total = i64::from(tz_h) * 3600 + i64::from(tz_m) * 60;
            if *sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn parse_timestamp_value(val: Option<&serde_json::Value>) -> i64 {
    let Some(v) = val else {
        return 0;
    };
    if let Some(s) = v.as_str() {
        return parse_rfc3339_epoch_ms(s).unwrap_or(0);
    }
    if let Some(n) = v.as_i64() {
        if n >= 1_000_000_000_000 {
            return n;
        }
        if n >= 1_000_000_000 {
            return n.saturating_mul(1000);
        }
    }
    0
}

fn sanitize_model_name(raw: Option<&str>) -> String {
    let Some(name) = raw else {
        return String::from(UNKNOWN_MODEL);
    };
    let clean = sanitize_discovery_text(name.trim(), MAX_USAGE_MODEL_NAME_BYTES);
    if clean.is_empty() {
        String::from(UNKNOWN_MODEL)
    } else {
        clean
    }
}

fn json_u64(val: &serde_json::Value, key: &str) -> u64 {
    val.get(key)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFlavor {
    Claude,
    Codex,
    Gemini,
    OpenCode,
    Kimi,
    Copilot,
}

impl LogFlavor {
    const fn provider(self) -> &'static str {
        match self {
            Self::Claude => "anthropic",
            Self::Codex => "openai",
            Self::Gemini => "google",
            Self::OpenCode => "opencode-go",
            Self::Kimi => "moonshot",
            Self::Copilot => "github-copilot",
        }
    }

    const fn source_kind(self) -> &'static str {
        match self {
            Self::Claude => "claude_jsonl",
            Self::Codex => "codex_jsonl",
            Self::Gemini => "gemini_json",
            Self::OpenCode => "opencode_json",
            Self::Kimi => "kimi_jsonl",
            Self::Copilot => "copilot_jsonl",
        }
    }

    const fn is_whole_json(self) -> bool {
        matches!(self, Self::Gemini | Self::OpenCode)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct TokenBucket {
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
    request_count: u64,
    last_event_epoch_ms: Option<i64>,
}

impl TokenBucket {
    fn add_event(&mut self, ev: &UsageEvent) {
        self.input_tokens = self.input_tokens.saturating_add(ev.input);
        self.output_tokens = self.output_tokens.saturating_add(ev.output);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(ev.cache_read);
        self.cache_write_tokens = self.cache_write_tokens.saturating_add(ev.cache_write);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(ev.reasoning);
        self.request_count = self.request_count.saturating_add(1);
        if ev.ts_ms > 0 {
            self.last_event_epoch_ms = Some(
                self.last_event_epoch_ms
                    .map_or(ev.ts_ms, |prev| prev.max(ev.ts_ms)),
            );
        }
    }

    const fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.reasoning_tokens)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UsageEvent {
    model: String,
    ts_ms: i64,
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    reasoning: u64,
}

impl UsageEvent {
    const fn is_zero(&self) -> bool {
        self.input == 0
            && self.output == 0
            && self.cache_read == 0
            && self.cache_write == 0
            && self.reasoning == 0
    }

    fn merge_max(&mut self, next: &Self) {
        self.input = self.input.max(next.input);
        self.output = self.output.max(next.output);
        self.cache_read = self.cache_read.max(next.cache_read);
        self.cache_write = self.cache_write.max(next.cache_write);
        self.reasoning = self.reasoning.max(next.reasoning);
        if next.ts_ms > self.ts_ms {
            self.ts_ms = next.ts_ms;
        }
        if self.model == UNKNOWN_MODEL && next.model != UNKNOWN_MODEL {
            self.model = next.model.clone();
        }
    }
}

#[derive(Debug, Clone)]
struct FileRollupCursor {
    flavor: LogFlavor,
    byte_offset: u64,
    last_len: u64,
    last_modified_ms: i64,
    whole_json_loaded: bool,
    skipping_oversized_line: bool,
    lines_parsed: u64,
    lines_skipped: u64,
    current_model: String,
    codex_prev_total: Option<(u64, u64, u64, u64)>,
    claude_active_ids: BTreeMap<String, UsageEvent>,
    settled_events: Vec<UsageEvent>,
    older_by_model: BTreeMap<String, TokenBucket>,
}

impl FileRollupCursor {
    fn new(flavor: LogFlavor) -> Self {
        Self {
            flavor,
            byte_offset: 0,
            last_len: 0,
            last_modified_ms: 0,
            whole_json_loaded: false,
            skipping_oversized_line: false,
            lines_parsed: 0,
            lines_skipped: 0,
            current_model: String::from(UNKNOWN_MODEL),
            codex_prev_total: None,
            claude_active_ids: BTreeMap::new(),
            settled_events: Vec::new(),
            older_by_model: BTreeMap::new(),
        }
    }

    fn reset(&mut self) {
        let flavor = self.flavor;
        *self = Self::new(flavor);
    }

    fn record_claude_event(&mut self, dedup_key: Option<String>, ev: UsageEvent) {
        if ev.is_zero() {
            return;
        }
        if let Some(key) = dedup_key {
            if let Some(existing) = self.claude_active_ids.get_mut(&key) {
                existing.merge_max(&ev);
                return;
            }
            if self.claude_active_ids.len() >= MAX_DEDUP_IDS_PER_FILE
                && let Some((oldest_key, evicted)) = self
                    .claude_active_ids
                    .iter()
                    .next()
                    .map(|(k, v)| (k.clone(), v.clone()))
            {
                self.claude_active_ids.remove(&oldest_key);
                self.settled_events.push(evicted);
            }
            self.claude_active_ids.insert(key, ev);
        } else {
            self.settled_events.push(ev);
        }
    }

    fn compact_older_events(&mut self, cutoff_30d_ms: i64) {
        let mut keep = Vec::with_capacity(self.settled_events.len());
        for ev in self.settled_events.drain(..) {
            if ev.ts_ms > 0 && ev.ts_ms < cutoff_30d_ms {
                self.older_by_model
                    .entry(ev.model.clone())
                    .or_default()
                    .add_event(&ev);
            } else {
                keep.push(ev);
            }
        }
        self.settled_events = keep;
    }

    fn process_line(&mut self, raw_line: &[u8]) {
        if raw_line.is_empty() || raw_line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        if raw_line.len() > MAX_ROLLUP_LINE_BYTES {
            self.lines_skipped = self.lines_skipped.saturating_add(1);
            return;
        }
        match self.flavor {
            LogFlavor::Claude => self.process_claude_line(raw_line),
            LogFlavor::Codex => self.process_codex_line(raw_line),
            LogFlavor::Kimi => self.process_kimi_line(raw_line),
            LogFlavor::Copilot => self.process_copilot_line(raw_line),
            LogFlavor::Gemini | LogFlavor::OpenCode => {}
        }
    }

    fn process_gemini_json(&mut self, bytes: &[u8], fallback_ts_ms: i64) {
        self.settled_events.clear();
        self.older_by_model.clear();
        self.lines_parsed = 0;
        self.lines_skipped = 0;
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            self.lines_skipped = 1;
            return;
        };
        let session_model =
            sanitize_model_name(val.get("model").and_then(serde_json::Value::as_str));
        let session_ts_ms =
            parse_timestamp_value(val.get("lastUpdated").or_else(|| val.get("startTime")));
        let base_ts_ms = if session_ts_ms > 0 {
            session_ts_ms
        } else {
            fallback_ts_ms
        };
        let Some(messages) = val.get("messages").and_then(serde_json::Value::as_array) else {
            return;
        };
        for msg in messages.iter().take(MAX_GEMINI_MESSAGES_PER_FILE) {
            if !msg.is_object() {
                continue;
            }
            let (input, output, cache_read, reasoning) =
                if let Some(tokens) = msg.get("tokens").filter(|t| t.is_object()) {
                    (
                        json_u64(tokens, "input"),
                        json_u64(tokens, "output"),
                        json_u64(tokens, "cached"),
                        json_u64(tokens, "thoughts"),
                    )
                } else if let Some(meta) = msg.get("usageMetadata").filter(|t| t.is_object()) {
                    (
                        json_u64(meta, "promptTokenCount"),
                        json_u64(meta, "candidatesTokenCount"),
                        json_u64(meta, "cachedContentTokenCount"),
                        json_u64(meta, "thoughtsTokenCount"),
                    )
                } else {
                    continue;
                };
            let msg_model = msg
                .get("model")
                .and_then(serde_json::Value::as_str)
                .map(|m| sanitize_model_name(Some(m)))
                .filter(|m| m != UNKNOWN_MODEL)
                .unwrap_or_else(|| session_model.clone());
            let msg_ts_ms = parse_timestamp_value(msg.get("timestamp"));
            let ts_ms = if msg_ts_ms > 0 { msg_ts_ms } else { base_ts_ms };
            let ev = UsageEvent {
                model: msg_model,
                ts_ms,
                input,
                output,
                cache_read,
                cache_write: 0,
                reasoning,
            };
            if !ev.is_zero() {
                self.settled_events.push(ev);
                self.lines_parsed = self.lines_parsed.saturating_add(1);
            }
        }
    }

    fn process_opencode_json(&mut self, bytes: &[u8], fallback_ts_ms: i64) {
        self.settled_events.clear();
        self.older_by_model.clear();
        self.lines_parsed = 0;
        self.lines_skipped = 0;
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            self.lines_skipped = 1;
            return;
        };
        if let Some(role) = val.get("role").and_then(serde_json::Value::as_str)
            && !role.eq_ignore_ascii_case("assistant")
        {
            return;
        }
        let Some(tokens) = val.get("tokens").filter(|t| t.is_object()) else {
            return;
        };
        let input = json_u64(tokens, "input");
        let output = json_u64(tokens, "output");
        let reasoning = json_u64(tokens, "reasoning");
        let (cache_read, cache_write) =
            if let Some(cache) = tokens.get("cache").filter(|c| c.is_object()) {
                (json_u64(cache, "read"), json_u64(cache, "write"))
            } else {
                (
                    json_u64(tokens, "cache_read"),
                    json_u64(tokens, "cache_write"),
                )
            };
        let raw_model_id = val
            .get("modelID")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                val.get("model")
                    .and_then(|m| m.get("modelID"))
                    .and_then(serde_json::Value::as_str)
            })
            .or_else(|| val.get("model").and_then(serde_json::Value::as_str));
        let model = match raw_model_id {
            Some(model_id) => {
                let provider_id = val
                    .get("providerID")
                    .and_then(serde_json::Value::as_str)
                    .map(|p| sanitize_discovery_text(p.trim(), MAX_USAGE_MODEL_NAME_BYTES))
                    .unwrap_or_default();
                let clean_id = sanitize_discovery_text(model_id.trim(), MAX_USAGE_MODEL_NAME_BYTES);
                if !provider_id.is_empty() && !clean_id.is_empty() && !clean_id.contains('/') {
                    sanitize_model_name(Some(&format!("{provider_id}/{clean_id}")))
                } else {
                    sanitize_model_name(Some(&clean_id))
                }
            }
            None => String::from(UNKNOWN_MODEL),
        };
        let time_obj = val.get("time");
        let parsed_ts = parse_timestamp_value(
            time_obj
                .and_then(|t| t.get("completed"))
                .or_else(|| time_obj.and_then(|t| t.get("created")))
                .or_else(|| val.get("timestamp")),
        );
        let ts_ms = if parsed_ts > 0 {
            parsed_ts
        } else {
            fallback_ts_ms
        };
        let ev = UsageEvent {
            model,
            ts_ms,
            input,
            output,
            cache_read,
            cache_write,
            reasoning,
        };
        if !ev.is_zero() {
            self.settled_events.push(ev);
            self.lines_parsed = 1;
        }
    }

    fn process_claude_line(&mut self, raw_line: &[u8]) {
        if !contains_subslice(raw_line, b"usage") {
            return;
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_line) else {
            self.lines_skipped = self.lines_skipped.saturating_add(1);
            return;
        };
        let msg = val.get("message");
        let Some(usage) = msg
            .and_then(|m| m.get("usage"))
            .or_else(|| val.get("usage"))
            .filter(|u| u.is_object())
        else {
            return;
        };
        let input = json_u64(usage, "input_tokens");
        let output = json_u64(usage, "output_tokens");
        let cache_read = json_u64(usage, "cache_read_input_tokens");
        let cache_write = json_u64(usage, "cache_creation_input_tokens");
        let model = sanitize_model_name(
            msg.and_then(|m| m.get("model"))
                .or_else(|| val.get("model"))
                .and_then(serde_json::Value::as_str),
        );
        let ts_ms = parse_timestamp_value(val.get("timestamp"));
        let dedup_key = msg
            .and_then(|m| m.get("id"))
            .and_then(serde_json::Value::as_str)
            .or_else(|| val.get("requestId").and_then(serde_json::Value::as_str))
            .map(|id| sanitize_discovery_text(id.trim(), MAX_USAGE_MODEL_NAME_BYTES))
            .filter(|id| !id.is_empty());

        let ev = UsageEvent {
            model,
            ts_ms,
            input,
            output,
            cache_read,
            cache_write,
            reasoning: 0,
        };
        self.record_claude_event(dedup_key, ev);
        self.lines_parsed = self.lines_parsed.saturating_add(1);
    }

    fn process_codex_line(&mut self, raw_line: &[u8]) {
        if !contains_subslice(raw_line, b"token_count")
            && !contains_subslice(raw_line, b"turn_context")
            && !contains_subslice(raw_line, b"session_meta")
        {
            return;
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_line) else {
            self.lines_skipped = self.lines_skipped.saturating_add(1);
            return;
        };
        let line_type = val
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let payload = val.get("payload");

        if line_type == "turn_context" || line_type == "session_meta" {
            if let Some(model_raw) = payload
                .and_then(|p| p.get("model"))
                .and_then(serde_json::Value::as_str)
            {
                let model = sanitize_model_name(Some(model_raw));
                if model != UNKNOWN_MODEL {
                    self.current_model = model;
                }
            }
            self.lines_parsed = self.lines_parsed.saturating_add(1);
            return;
        }

        if line_type != "event_msg" {
            return;
        }
        let Some(p) = payload else {
            return;
        };
        if p.get("type").and_then(serde_json::Value::as_str) != Some("token_count") {
            return;
        }
        let Some(info) = p.get("info").filter(|i| i.is_object()) else {
            return;
        };
        let total_obj = info
            .get("total_token_usage")
            .filter(|t| t.is_object())
            .map(|t| {
                (
                    json_u64(t, "input_tokens"),
                    json_u64(t, "output_tokens"),
                    json_u64(t, "cached_input_tokens"),
                    json_u64(t, "reasoning_output_tokens"),
                )
            });

        let (input, output, cache_read, reasoning) =
            if let Some(last) = info.get("last_token_usage").filter(|u| u.is_object()) {
                // A repeated event with the same cumulative totals reports no new request.
                let repeat = total_obj.is_some() && total_obj == self.codex_prev_total;
                if let Some(tot) = total_obj {
                    self.codex_prev_total = Some(tot);
                }
                if repeat {
                    (0, 0, 0, 0)
                } else {
                    (
                        json_u64(last, "input_tokens"),
                        json_u64(last, "output_tokens"),
                        json_u64(last, "cached_input_tokens"),
                        json_u64(last, "reasoning_output_tokens"),
                    )
                }
            } else if let Some(tot) = total_obj {
                let prev = self.codex_prev_total.unwrap_or((0, 0, 0, 0));
                let delta = (
                    tot.0.saturating_sub(prev.0),
                    tot.1.saturating_sub(prev.1),
                    tot.2.saturating_sub(prev.2),
                    tot.3.saturating_sub(prev.3),
                );
                self.codex_prev_total = Some(tot);
                delta
            } else {
                return;
            };

        let ev = UsageEvent {
            model: self.current_model.clone(),
            ts_ms: parse_timestamp_value(val.get("timestamp")),
            input,
            output,
            cache_read,
            cache_write: 0,
            reasoning,
        };
        if !ev.is_zero() {
            self.settled_events.push(ev);
        }
        self.lines_parsed = self.lines_parsed.saturating_add(1);
    }

    fn process_kimi_line(&mut self, raw_line: &[u8]) {
        if !contains_subslice(raw_line, b"usage") && !contains_subslice(raw_line, b"tokens") {
            return;
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_line) else {
            self.lines_skipped = self.lines_skipped.saturating_add(1);
            return;
        };
        let payload = val.get("payload");
        let model_raw = val
            .get("model")
            .or_else(|| payload.and_then(|p| p.get("model")))
            .or_else(|| val.get("metadata").and_then(|m| m.get("model")))
            .and_then(serde_json::Value::as_str);
        let model = model_raw
            .map(|m| sanitize_model_name(Some(m)))
            .filter(|m| m != UNKNOWN_MODEL)
            .unwrap_or_else(|| self.current_model.clone());
        if model != UNKNOWN_MODEL {
            self.current_model = model.clone();
        }
        let Some(usage) = val
            .get("token_usage")
            .or_else(|| val.get("usage"))
            .or_else(|| payload.and_then(|p| p.get("token_usage")))
            .or_else(|| payload.and_then(|p| p.get("usage")))
            .filter(|u| u.is_object())
        else {
            return;
        };
        let input = json_u64(usage, "input_tokens").max(json_u64(usage, "prompt_tokens"));
        let output = json_u64(usage, "output_tokens").max(json_u64(usage, "completion_tokens"));
        let cache_read = json_u64(usage, "cache_read_input_tokens")
            .max(json_u64(usage, "cached_tokens"))
            .max(json_u64(usage, "cache_read_tokens"));
        let cache_write = json_u64(usage, "cache_creation_input_tokens")
            .max(json_u64(usage, "cache_write_tokens"));
        let reasoning =
            json_u64(usage, "reasoning_tokens").max(json_u64(usage, "reasoning_output_tokens"));
        let ts_ms = parse_timestamp_value(
            val.get("timestamp")
                .or_else(|| val.get("ts"))
                .or_else(|| val.get("created_at")),
        );
        let ev = UsageEvent {
            model,
            ts_ms,
            input,
            output,
            cache_read,
            cache_write,
            reasoning,
        };
        if !ev.is_zero() {
            self.settled_events.push(ev);
        }
        self.lines_parsed = self.lines_parsed.saturating_add(1);
    }

    fn process_copilot_line(&mut self, raw_line: &[u8]) {
        if !contains_subslice(raw_line, b"usage")
            && !contains_subslice(raw_line, b"Tokens")
            && !contains_subslice(raw_line, b"tokens")
        {
            return;
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_line) else {
            self.lines_skipped = self.lines_skipped.saturating_add(1);
            return;
        };
        let data = val.get("data");
        let payload = val.get("payload");
        let line_type = val
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let model_raw = val
            .get("model")
            .or_else(|| data.and_then(|d| d.get("model")))
            .or_else(|| payload.and_then(|p| p.get("model")))
            .and_then(serde_json::Value::as_str);
        let model = model_raw
            .map(|m| sanitize_model_name(Some(m)))
            .filter(|m| m != UNKNOWN_MODEL)
            .unwrap_or_else(|| self.current_model.clone());
        if model != UNKNOWN_MODEL {
            self.current_model = model.clone();
        }
        let Some(usage) = val
            .get("usage")
            .or_else(|| data.and_then(|d| d.get("usage")))
            .or_else(|| payload.and_then(|p| p.get("usage")))
            .or(
                if matches!(line_type, "assistant.usage" | "session.usage") {
                    data
                } else {
                    None
                },
            )
            .filter(|u| u.is_object())
        else {
            return;
        };
        let input = json_u64(usage, "inputTokens").max(json_u64(usage, "input_tokens"));
        let output = json_u64(usage, "outputTokens").max(json_u64(usage, "output_tokens"));
        let cache_read =
            json_u64(usage, "cacheReadTokens").max(json_u64(usage, "cache_read_tokens"));
        let cache_write =
            json_u64(usage, "cacheWriteTokens").max(json_u64(usage, "cache_write_tokens"));
        let reasoning = json_u64(usage, "reasoningTokens").max(json_u64(usage, "reasoning_tokens"));
        let ts_ms = parse_timestamp_value(val.get("timestamp").or_else(|| val.get("ts")));
        let ev = UsageEvent {
            model,
            ts_ms,
            input,
            output,
            cache_read,
            cache_write,
            reasoning,
        };
        if !ev.is_zero() {
            self.settled_events.push(ev);
        }
        self.lines_parsed = self.lines_parsed.saturating_add(1);
    }

    fn consume_chunk(&mut self, bytes: &[u8]) {
        let mut pos = 0usize;
        while pos < bytes.len() {
            if self.skipping_oversized_line {
                if let Some(rel_nl) = bytes[pos..].iter().position(|&b| b == b'\n') {
                    pos += rel_nl + 1;
                    self.byte_offset = self.byte_offset.saturating_add((rel_nl + 1) as u64);
                    self.skipping_oversized_line = false;
                } else {
                    let rem = bytes.len() - pos;
                    self.byte_offset = self.byte_offset.saturating_add(rem as u64);
                    break;
                }
                continue;
            }
            if let Some(rel_nl) = bytes[pos..].iter().position(|&b| b == b'\n') {
                let raw = &bytes[pos..pos + rel_nl];
                let line = raw.strip_suffix(b"\r").unwrap_or(raw);
                self.process_line(line);
                let step = rel_nl + 1;
                pos += step;
                self.byte_offset = self.byte_offset.saturating_add(step as u64);
            } else {
                let rem = bytes.len() - pos;
                if rem > MAX_ROLLUP_LINE_BYTES {
                    self.lines_skipped = self.lines_skipped.saturating_add(1);
                    self.byte_offset = self.byte_offset.saturating_add(rem as u64);
                    self.skipping_oversized_line = true;
                }
                // Otherwise leave `byte_offset` at the start of the partial trailing line.
                break;
            }
        }
    }
}

fn is_matching_usage_file(path: &Path, flavor: LogFlavor) -> bool {
    match flavor {
        LogFlavor::Claude | LogFlavor::Codex | LogFlavor::Kimi | LogFlavor::Copilot => path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl")),
        LogFlavor::Gemini => {
            let in_chats = path
                .parent()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("chats"));
            let name_ok = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                let lower = n.to_ascii_lowercase();
                lower.starts_with("session-") && lower.ends_with(".json")
            });
            in_chats && name_ok
        }
        LogFlavor::OpenCode => path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json")),
    }
}

fn discover_usage_files(
    fs: &dyn UsageRollupFs,
    root: &Path,
    flavor: LogFlavor,
) -> (Vec<(PathBuf, LogFlavor)>, u16) {
    let mut found = Vec::new();
    let mut skips = 0u16;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if found.len() >= MAX_ROLLUP_FILES_PER_PROVIDER {
            break;
        }
        let (entries, dir_skips) = fs.list_dir_entries_safe(&dir, MAX_DIR_ENTRIES_PER_LEVEL);
        skips = skips.saturating_add(dir_skips);
        for (path, kind) in entries {
            if found.len() >= MAX_ROLLUP_FILES_PER_PROVIDER {
                break;
            }
            match kind {
                MetadataStat::Directory if depth < MAX_ROLLUP_DIR_DEPTH => {
                    stack.push((path, depth + 1));
                }
                MetadataStat::RegularFile if is_matching_usage_file(&path, flavor) => {
                    found.push((path, flavor));
                }
                _ => {}
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    (found, skips)
}

fn provider_roots(fs: &dyn UsageRollupFs) -> Vec<(PathBuf, LogFlavor)> {
    let home = fs.home_dir();
    let mut roots = Vec::new();
    if let Some(claude_dir) = fs.env_var_value("CLAUDE_CONFIG_DIR") {
        roots.push((
            PathBuf::from(claude_dir).join("projects"),
            LogFlavor::Claude,
        ));
    } else if let Some(ref h) = home {
        roots.push((h.join(".claude").join("projects"), LogFlavor::Claude));
    }
    if let Some(codex_home) = fs.env_var_value("CODEX_HOME") {
        roots.push((PathBuf::from(codex_home).join("sessions"), LogFlavor::Codex));
    } else if let Some(ref h) = home {
        roots.push((h.join(".codex").join("sessions"), LogFlavor::Codex));
    }
    if let Some(gemini_dir) = fs.env_var_value("GEMINI_CONFIG_DIR") {
        roots.push((PathBuf::from(gemini_dir).join("tmp"), LogFlavor::Gemini));
    } else if let Some(ref h) = home {
        roots.push((h.join(".gemini").join("tmp"), LogFlavor::Gemini));
    }
    if let Some(xdg_data) = fs.env_var_value("XDG_DATA_HOME") {
        roots.push((
            PathBuf::from(xdg_data)
                .join("opencode")
                .join("storage")
                .join("message"),
            LogFlavor::OpenCode,
        ));
    } else if let Some(ref h) = home {
        roots.push((
            h.join(".local")
                .join("share")
                .join("opencode")
                .join("storage")
                .join("message"),
            LogFlavor::OpenCode,
        ));
    }
    #[cfg(target_os = "macos")]
    if let Some(ref h) = home {
        let mac_root = h
            .join("Library")
            .join("Application Support")
            .join("opencode")
            .join("storage")
            .join("message");
        if !roots.iter().any(|(p, _)| p == &mac_root) {
            roots.push((mac_root, LogFlavor::OpenCode));
        }
    }
    if let Some(kimi_home) = fs.env_var_value("KIMI_HOME") {
        roots.push((PathBuf::from(kimi_home).join("sessions"), LogFlavor::Kimi));
    } else if let Some(ref h) = home {
        roots.push((h.join(".kimi").join("sessions"), LogFlavor::Kimi));
    }
    if let Some(copilot_home) = fs.env_var_value("COPILOT_HOME") {
        roots.push((
            PathBuf::from(copilot_home).join("session-state"),
            LogFlavor::Copilot,
        ));
    } else if let Some(ref h) = home {
        roots.push((h.join(".copilot").join("session-state"), LogFlavor::Copilot));
    }
    roots
}

/// Incremental in-memory cursor state for offline session JSONL rollups.
#[derive(Debug, Default)]
pub struct OfflineUsageRollupState {
    rollup_epoch: u64,
    bytes_read_total: u64,
    files: BTreeMap<PathBuf, FileRollupCursor>,
}

impl OfflineUsageRollupState {
    /// Creates an empty scanner state performing zero filesystem accesses.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans Claude Code and Codex CLI JSONL roots incrementally when opted in.
    ///
    /// When `[host_discovery].allow_session_usage_scan` is `false` (the default), clears any
    /// in-memory state and returns [`HostUsageRollupResp::disabled`] with zero filesystem calls.
    pub fn scan_incremental(
        &mut self,
        fs: &dyn UsageRollupFs,
        mdm: &HostDiscoveryConfig,
    ) -> HostUsageRollupResp {
        if !mdm.enabled || !mdm.allow_account_probes || !mdm.allow_session_usage_scan {
            self.files.clear();
            self.bytes_read_total = 0;
            return HostUsageRollupResp::disabled();
        }

        let start = Instant::now();
        let now_ms = fs.now_epoch_ms();
        let today_start_ms = now_ms - now_ms.rem_euclid(DAY_MS);
        let last_7d_start_ms = today_start_ms.saturating_sub(6 * DAY_MS);
        let last_30d_start_ms = today_start_ms.saturating_sub(29 * DAY_MS);

        let mut symlink_skips = 0u16;
        let mut truncated_files = 0u16;
        let mut changed = self.rollup_epoch == 0;
        let mut remaining_budget = MAX_ROLLUP_BYTES_PER_SCAN;

        let mut discovered = Vec::new();
        for (root, flavor) in provider_roots(fs) {
            let (files, skips) = discover_usage_files(fs, &root, flavor);
            symlink_skips = symlink_skips.saturating_add(skips);
            discovered.extend(files);
        }

        let active_paths: BTreeSet<PathBuf> = discovered.iter().map(|(p, _)| p.clone()).collect();
        let prev_len = self.files.len();
        self.files.retain(|k, _| active_paths.contains(k));
        if self.files.len() != prev_len {
            changed = true;
        }

        for (path, flavor) in discovered {
            let meta = match fs.stat_regular_nofollow(&path) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    if self.files.remove(&path).is_some() {
                        changed = true;
                    }
                    continue;
                }
                Err(ProbeFileSkip::SymlinkOrSpecial) => {
                    symlink_skips = symlink_skips.saturating_add(1);
                    self.files.remove(&path);
                    continue;
                }
                Err(_) => continue,
            };

            let cursor = self
                .files
                .entry(path.clone())
                .or_insert_with(|| FileRollupCursor::new(flavor));
            if cursor.flavor != flavor {
                cursor.reset();
                cursor.flavor = flavor;
                changed = true;
            }
            let mut drop_cursor = false;
            if flavor.is_whole_json() {
                if cursor.whole_json_loaded
                    && cursor.last_len == meta.len
                    && cursor.last_modified_ms == meta.modified_ms
                {
                    continue;
                }
                if meta.len > MAX_ROLLUP_JSON_FILE_BYTES as u64 {
                    cursor.settled_events.clear();
                    cursor.older_by_model.clear();
                    cursor.lines_parsed = 0;
                    cursor.lines_skipped = 1;
                    cursor.last_len = meta.len;
                    cursor.last_modified_ms = meta.modified_ms;
                    cursor.whole_json_loaded = true;
                    changed = true;
                    continue;
                }
                if meta.len > remaining_budget as u64 {
                    // Defer whole-JSON file until next scan rather than parsing truncated bytes.
                    continue;
                }
                let to_read = usize::try_from(meta.len).unwrap_or(MAX_ROLLUP_JSON_FILE_BYTES);
                match fs.read_range_nofollow(&path, 0, to_read) {
                    Ok(bytes) => {
                        remaining_budget = remaining_budget.saturating_sub(bytes.len());
                        self.bytes_read_total =
                            self.bytes_read_total.saturating_add(bytes.len() as u64);
                        cursor.last_len = meta.len;
                        cursor.last_modified_ms = meta.modified_ms;
                        cursor.whole_json_loaded = true;
                        match flavor {
                            LogFlavor::Gemini => {
                                cursor.process_gemini_json(&bytes, meta.modified_ms);
                            }
                            LogFlavor::OpenCode => {
                                cursor.process_opencode_json(&bytes, meta.modified_ms);
                            }
                            LogFlavor::Claude
                            | LogFlavor::Codex
                            | LogFlavor::Kimi
                            | LogFlavor::Copilot => {}
                        }
                        changed = true;
                    }
                    Err(ProbeFileSkip::SymlinkOrSpecial) => {
                        symlink_skips = symlink_skips.saturating_add(1);
                        drop_cursor = true;
                    }
                    _ => {}
                }
            } else {
                if meta.len < cursor.byte_offset {
                    cursor.reset();
                    truncated_files = truncated_files.saturating_add(1);
                    changed = true;
                }
                cursor.last_len = meta.len;
                cursor.last_modified_ms = meta.modified_ms;

                if meta.len > cursor.byte_offset && remaining_budget > 0 {
                    let to_read_u64 = (meta.len - cursor.byte_offset).min(remaining_budget as u64);
                    let to_read = usize::try_from(to_read_u64).unwrap_or(remaining_budget);
                    match fs.read_range_nofollow(&path, cursor.byte_offset, to_read) {
                        Ok(bytes) if !bytes.is_empty() => {
                            let read_n = bytes.len();
                            remaining_budget = remaining_budget.saturating_sub(read_n);
                            self.bytes_read_total =
                                self.bytes_read_total.saturating_add(read_n as u64);
                            cursor.consume_chunk(&bytes);
                            changed = true;
                        }
                        Err(ProbeFileSkip::SymlinkOrSpecial) => {
                            symlink_skips = symlink_skips.saturating_add(1);
                            drop_cursor = true;
                        }
                        _ => {}
                    }
                }
            }
            if drop_cursor {
                self.files.remove(&path);
                changed = true;
            } else {
                cursor.compact_older_events(last_30d_start_ms);
            }
        }

        if changed {
            self.rollup_epoch = self.rollup_epoch.saturating_add(1);
        }

        let mut by_provider: BTreeMap<(&'static str, &'static str), OfflineProviderRollupDto> =
            BTreeMap::new();
        let mut by_model: BTreeMap<(&'static str, String), TokenBucket> = BTreeMap::new();

        for cursor in self.files.values() {
            let prov_entry = by_provider
                .entry((cursor.flavor.provider(), cursor.flavor.source_kind()))
                .or_insert_with(|| OfflineProviderRollupDto {
                    provider: cursor.flavor.provider().to_owned(),
                    source_kind: cursor.flavor.source_kind().to_owned(),
                    accuracy: UsageAccuracy::Estimated,
                    files_scanned: 0,
                    lines_parsed: 0,
                    lines_skipped: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                    reasoning_tokens: 0,
                    request_count: 0,
                    today_input_tokens: 0,
                    today_output_tokens: 0,
                    last_7d_input_tokens: 0,
                    last_7d_output_tokens: 0,
                    last_30d_input_tokens: 0,
                    last_30d_output_tokens: 0,
                    last_event_epoch_ms: None,
                });
            prov_entry.files_scanned = prov_entry.files_scanned.saturating_add(1);
            prov_entry.lines_parsed = prov_entry.lines_parsed.saturating_add(cursor.lines_parsed);
            prov_entry.lines_skipped = prov_entry
                .lines_skipped
                .saturating_add(cursor.lines_skipped);

            for (model, bucket) in &cursor.older_by_model {
                prov_entry.input_tokens =
                    prov_entry.input_tokens.saturating_add(bucket.input_tokens);
                prov_entry.output_tokens = prov_entry
                    .output_tokens
                    .saturating_add(bucket.output_tokens);
                prov_entry.cache_read_tokens = prov_entry
                    .cache_read_tokens
                    .saturating_add(bucket.cache_read_tokens);
                prov_entry.cache_write_tokens = prov_entry
                    .cache_write_tokens
                    .saturating_add(bucket.cache_write_tokens);
                prov_entry.reasoning_tokens = prov_entry
                    .reasoning_tokens
                    .saturating_add(bucket.reasoning_tokens);
                prov_entry.request_count = prov_entry
                    .request_count
                    .saturating_add(bucket.request_count);
                if let Some(ts) = bucket.last_event_epoch_ms {
                    prov_entry.last_event_epoch_ms = Some(
                        prov_entry
                            .last_event_epoch_ms
                            .map_or(ts, |prev| prev.max(ts)),
                    );
                }
                let mb = by_model
                    .entry((cursor.flavor.provider(), model.clone()))
                    .or_default();
                mb.input_tokens = mb.input_tokens.saturating_add(bucket.input_tokens);
                mb.output_tokens = mb.output_tokens.saturating_add(bucket.output_tokens);
                mb.cache_read_tokens = mb
                    .cache_read_tokens
                    .saturating_add(bucket.cache_read_tokens);
                mb.cache_write_tokens = mb
                    .cache_write_tokens
                    .saturating_add(bucket.cache_write_tokens);
                mb.reasoning_tokens = mb.reasoning_tokens.saturating_add(bucket.reasoning_tokens);
                mb.request_count = mb.request_count.saturating_add(bucket.request_count);
                if let Some(ts) = bucket.last_event_epoch_ms {
                    mb.last_event_epoch_ms =
                        Some(mb.last_event_epoch_ms.map_or(ts, |prev| prev.max(ts)));
                }
            }

            let all_events = cursor
                .settled_events
                .iter()
                .chain(cursor.claude_active_ids.values());
            for ev in all_events {
                prov_entry.input_tokens = prov_entry.input_tokens.saturating_add(ev.input);
                prov_entry.output_tokens = prov_entry.output_tokens.saturating_add(ev.output);
                prov_entry.cache_read_tokens =
                    prov_entry.cache_read_tokens.saturating_add(ev.cache_read);
                prov_entry.cache_write_tokens =
                    prov_entry.cache_write_tokens.saturating_add(ev.cache_write);
                prov_entry.reasoning_tokens =
                    prov_entry.reasoning_tokens.saturating_add(ev.reasoning);
                prov_entry.request_count = prov_entry.request_count.saturating_add(1);
                if ev.ts_ms > 0 {
                    prov_entry.last_event_epoch_ms = Some(
                        prov_entry
                            .last_event_epoch_ms
                            .map_or(ev.ts_ms, |prev| prev.max(ev.ts_ms)),
                    );
                    if ev.ts_ms >= today_start_ms {
                        prov_entry.today_input_tokens =
                            prov_entry.today_input_tokens.saturating_add(ev.input);
                        prov_entry.today_output_tokens =
                            prov_entry.today_output_tokens.saturating_add(ev.output);
                    }
                    if ev.ts_ms >= last_7d_start_ms {
                        prov_entry.last_7d_input_tokens =
                            prov_entry.last_7d_input_tokens.saturating_add(ev.input);
                        prov_entry.last_7d_output_tokens =
                            prov_entry.last_7d_output_tokens.saturating_add(ev.output);
                    }
                    if ev.ts_ms >= last_30d_start_ms {
                        prov_entry.last_30d_input_tokens =
                            prov_entry.last_30d_input_tokens.saturating_add(ev.input);
                        prov_entry.last_30d_output_tokens =
                            prov_entry.last_30d_output_tokens.saturating_add(ev.output);
                    }
                }
                by_model
                    .entry((cursor.flavor.provider(), ev.model.clone()))
                    .or_default()
                    .add_event(ev);
            }
        }

        let mut providers: Vec<OfflineProviderRollupDto> = by_provider.into_values().collect();
        providers.truncate(MAX_USAGE_ROLLUP_PROVIDERS);

        let mut models_raw: Vec<((&'static str, String), TokenBucket)> =
            by_model.into_iter().collect();
        models_raw.sort_by(|a, b| {
            b.1.total_tokens()
                .cmp(&a.1.total_tokens())
                .then_with(|| a.0.cmp(&b.0))
        });
        models_raw.truncate(MAX_USAGE_ROLLUP_MODELS);
        let models = models_raw
            .into_iter()
            .map(|((provider, model), bucket)| OfflineModelUsageDto {
                provider: provider.to_owned(),
                model,
                input_tokens: bucket.input_tokens,
                output_tokens: bucket.output_tokens,
                cache_read_tokens: bucket.cache_read_tokens,
                cache_write_tokens: bucket.cache_write_tokens,
                reasoning_tokens: bucket.reasoning_tokens,
                request_count: bucket.request_count,
                last_event_epoch_ms: bucket.last_event_epoch_ms,
            })
            .collect();

        let scan_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
        let files_tracked = u32::try_from(self.files.len()).unwrap_or(u32::MAX);

        HostUsageRollupResp {
            enabled: true,
            rollup_epoch: self.rollup_epoch,
            scan_ms,
            files_tracked,
            bytes_read_total: self.bytes_read_total,
            symlink_skips,
            truncated_files,
            providers,
            models,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeUsageFs {
        home: PathBuf,
        env: BTreeMap<String, String>,
        files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
        symlinks: BTreeSet<PathBuf>,
        now_ms: i64,
        fs_calls: Mutex<usize>,
        reads: Mutex<Vec<(PathBuf, u64, usize)>>,
    }

    impl FakeUsageFs {
        fn new(home: &str, now_ms: i64) -> Self {
            Self {
                home: PathBuf::from(home),
                env: BTreeMap::new(),
                files: Mutex::new(BTreeMap::new()),
                symlinks: BTreeSet::new(),
                now_ms,
                fs_calls: Mutex::new(0),
                reads: Mutex::new(Vec::new()),
            }
        }

        fn put_file(&self, path: &str, data: impl AsRef<[u8]>) {
            if let Ok(mut g) = self.files.lock() {
                g.insert(PathBuf::from(path), data.as_ref().to_vec());
            }
        }

        fn append_file(&self, path: &str, data: impl AsRef<[u8]>) {
            if let Ok(mut g) = self.files.lock() {
                g.entry(PathBuf::from(path))
                    .or_default()
                    .extend_from_slice(data.as_ref());
            }
        }
    }

    impl UsageRollupFs for FakeUsageFs {
        fn home_dir(&self) -> Option<PathBuf> {
            if let Ok(mut c) = self.fs_calls.lock() {
                *c += 1;
            }
            Some(self.home.clone())
        }

        fn env_var_value(&self, key: &str) -> Option<String> {
            self.env.get(key).cloned()
        }

        fn stat_regular_nofollow(
            &self,
            path: &Path,
        ) -> Result<Option<RollupFileMeta>, ProbeFileSkip> {
            if let Ok(mut c) = self.fs_calls.lock() {
                *c += 1;
            }
            if self.symlinks.contains(path) {
                return Err(ProbeFileSkip::SymlinkOrSpecial);
            }
            let Ok(g) = self.files.lock() else {
                return Err(ProbeFileSkip::IoError);
            };
            Ok(g.get(path).map(|b| RollupFileMeta {
                len: b.len() as u64,
                modified_ms: self.now_ms,
            }))
        }

        fn list_dir_entries_safe(
            &self,
            dir: &Path,
            max_entries: usize,
        ) -> (Vec<(PathBuf, MetadataStat)>, u16) {
            if let Ok(mut c) = self.fs_calls.lock() {
                *c += 1;
            }
            if self.symlinks.contains(dir) {
                return (Vec::new(), 1);
            }
            let Ok(g) = self.files.lock() else {
                return (Vec::new(), 0);
            };
            let mut dirs = BTreeSet::new();
            let mut entries = Vec::new();
            let mut skips = 0u16;
            for key in g.keys().chain(self.symlinks.iter()) {
                let Ok(rel) = key.strip_prefix(dir) else {
                    continue;
                };
                let mut comps = rel.components();
                let Some(first) = comps.next() else {
                    continue;
                };
                let child = dir.join(first.as_os_str());
                if self.symlinks.contains(&child) {
                    if comps.next().is_none() || dirs.insert(child.clone()) {
                        skips = skips.saturating_add(1);
                    }
                    continue;
                }
                if comps.next().is_some() {
                    if dirs.insert(child.clone()) {
                        entries.push((child, MetadataStat::Directory));
                    }
                } else {
                    entries.push((child, MetadataStat::RegularFile));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.truncate(max_entries);
            (entries, skips)
        }

        fn read_range_nofollow(
            &self,
            path: &Path,
            offset: u64,
            max_bytes: usize,
        ) -> Result<Vec<u8>, ProbeFileSkip> {
            if self.symlinks.contains(path) {
                return Err(ProbeFileSkip::SymlinkOrSpecial);
            }
            if let Ok(mut r) = self.reads.lock() {
                r.push((path.to_path_buf(), offset, max_bytes));
            }
            let Ok(g) = self.files.lock() else {
                return Err(ProbeFileSkip::IoError);
            };
            let Some(data) = g.get(path) else {
                return Err(ProbeFileSkip::NotFound);
            };
            let start = usize::try_from(offset)
                .unwrap_or(data.len())
                .min(data.len());
            let end = start.saturating_add(max_bytes).min(data.len());
            Ok(data[start..end].to_vec())
        }

        fn now_epoch_ms(&self) -> i64 {
            self.now_ms
        }
    }

    fn opted_in_cfg() -> HostDiscoveryConfig {
        HostDiscoveryConfig {
            allow_session_usage_scan: true,
            ..HostDiscoveryConfig::default()
        }
    }

    #[test]
    fn disabled_default_performs_zero_fs_calls() {
        let now_ms = parse_rfc3339_epoch_ms("2027-01-02T12:00:00Z").unwrap_or(0);
        let fs = FakeUsageFs::new("/home/u", now_ms);
        fs.put_file("/home/u/.claude/projects/p1/s1.jsonl", b"{}\n");
        let mut state = OfflineUsageRollupState::new();
        let resp = state.scan_incremental(&fs, &HostDiscoveryConfig::default());
        assert!(!resp.enabled);
        assert!(resp.providers.is_empty());
        assert_eq!(*fs.fs_calls.lock().unwrap_or_else(|p| p.into_inner()), 0);
    }

    #[test]
    fn rfc3339_parser_handles_utc_offsets_and_invalid_inputs() {
        assert_eq!(parse_rfc3339_epoch_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_epoch_ms("1970-01-01T01:00:00.250+01:00"),
            Some(250)
        );
        assert_eq!(
            parse_rfc3339_epoch_ms("2027-01-02T00:00:00Z"),
            Some(1_798_848_000_000)
        );
        assert_eq!(parse_rfc3339_epoch_ms("2027-13-02T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_epoch_ms("not-a-date"), None);
    }

    #[test]
    fn claude_dedup_codex_deltas_windows_and_secret_isolation() {
        let now_ms = parse_rfc3339_epoch_ms("2027-01-02T12:00:00Z").unwrap_or(0);
        let fs = FakeUsageFs::new("/home/u", now_ms);
        let secret = "sk-ant-api03-SUPERSECRETVALUE999";

        // Streaming duplicate message.id (first partial, second final) + older 10d line + prompt secret.
        let claude_log = format!(
            concat!(
                "{{\"timestamp\":\"2027-01-02T08:00:00Z\",\"message\":{{\"id\":\"msg_1\",\"model\":\"claude-sonnet-4-6\",\"content\":\"{secret}\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":10,\"cache_read_input_tokens\":50,\"cache_creation_input_tokens\":20}}}}}}\n",
                "{{\"timestamp\":\"2027-01-02T08:00:02Z\",\"message\":{{\"id\":\"msg_1\",\"model\":\"claude-sonnet-4-6\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":45,\"cache_read_input_tokens\":50,\"cache_creation_input_tokens\":20}}}}}}\n",
                "{{\"timestamp\":\"2026-12-23T08:00:00Z\",\"message\":{{\"id\":\"msg_old\",\"model\":\"claude-opus-4-6\",\"usage\":{{\"input_tokens\":200,\"output_tokens\":50}}}}}}\n"
            ),
            secret = secret
        );
        fs.put_file("/home/u/.claude/projects/repo-a/sess1.jsonl", claude_log);

        // Codex turn_context + last_token_usage + cumulative fallback delta.
        let codex_log = concat!(
            "{\"timestamp\":\"2027-01-02T09:00:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5-codex\"}}\n",
            "{\"timestamp\":\"2027-01-02T09:00:05Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":300,\"output_tokens\":60,\"cached_input_tokens\":100,\"reasoning_output_tokens\":25},\"total_token_usage\":{\"input_tokens\":300,\"output_tokens\":60,\"cached_input_tokens\":100,\"reasoning_output_tokens\":25}}}}\n",
            "{\"timestamp\":\"2027-01-02T09:00:15Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":450,\"output_tokens\":110,\"cached_input_tokens\":150,\"reasoning_output_tokens\":40}}}}\n",
        );
        fs.put_file(
            "/home/u/.codex/sessions/2027/01/02/rollout.jsonl",
            codex_log,
        );

        let mut state = OfflineUsageRollupState::new();
        let resp = state.scan_incremental(&fs, &opted_in_cfg());
        assert!(resp.enabled);
        assert_eq!(resp.files_tracked, 2);
        assert_eq!(resp.providers.len(), 2);

        let anthropic = resp.providers.iter().find(|p| p.provider == "anthropic");
        assert!(anthropic.is_some());
        if let Some(a) = anthropic {
            assert_eq!(a.accuracy, UsageAccuracy::Estimated);
            assert_eq!(a.input_tokens, 300);
            assert_eq!(a.output_tokens, 95);
            assert_eq!(a.cache_read_tokens, 50);
            assert_eq!(a.cache_write_tokens, 20);
            assert_eq!(a.request_count, 2);
            assert_eq!(a.today_input_tokens, 100);
            assert_eq!(a.today_output_tokens, 45);
            assert_eq!(a.last_7d_input_tokens, 100);
            assert_eq!(a.last_30d_input_tokens, 300);
        }

        let openai = resp.providers.iter().find(|p| p.provider == "openai");
        assert!(openai.is_some());
        if let Some(o) = openai {
            assert_eq!(o.input_tokens, 450);
            assert_eq!(o.output_tokens, 110);
            assert_eq!(o.cache_read_tokens, 150);
            assert_eq!(o.reasoning_tokens, 40);
            assert_eq!(o.request_count, 2);
        }

        let serialized = serde_json::to_string(&resp).unwrap_or_default();
        assert!(!serialized.contains(secret));
        assert!(resp.validate_bounds().is_ok());
    }

    #[test]
    fn codex_repeated_token_count_with_same_totals_counts_once() {
        let now_ms = parse_rfc3339_epoch_ms("2027-01-02T12:00:00Z").unwrap_or(0);
        let fs = FakeUsageFs::new("/home/u", now_ms);

        // The third `token_count` event repeats the second one with the same totals.
        let codex_log = concat!(
            "{\"timestamp\":\"2027-01-02T09:00:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5-codex\"}}\n",
            "{\"timestamp\":\"2027-01-02T09:00:05Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":300,\"output_tokens\":60,\"cached_input_tokens\":100,\"reasoning_output_tokens\":25},\"total_token_usage\":{\"input_tokens\":300,\"output_tokens\":60,\"cached_input_tokens\":100,\"reasoning_output_tokens\":25}}}}\n",
            "{\"timestamp\":\"2027-01-02T09:00:15Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":150,\"output_tokens\":50,\"cached_input_tokens\":50,\"reasoning_output_tokens\":15},\"total_token_usage\":{\"input_tokens\":450,\"output_tokens\":110,\"cached_input_tokens\":150,\"reasoning_output_tokens\":40}}}}\n",
            "{\"timestamp\":\"2027-01-02T09:00:16Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":150,\"output_tokens\":50,\"cached_input_tokens\":50,\"reasoning_output_tokens\":15},\"total_token_usage\":{\"input_tokens\":450,\"output_tokens\":110,\"cached_input_tokens\":150,\"reasoning_output_tokens\":40}}}}\n",
        );
        fs.put_file(
            "/home/u/.codex/sessions/2027/01/02/rollout.jsonl",
            codex_log,
        );

        let mut state = OfflineUsageRollupState::new();
        let resp = state.scan_incremental(&fs, &opted_in_cfg());
        let openai = resp.providers.iter().find(|p| p.provider == "openai");
        assert!(openai.is_some());
        if let Some(o) = openai {
            assert_eq!(
                (
                    o.input_tokens,
                    o.output_tokens,
                    o.cache_read_tokens,
                    o.reasoning_tokens,
                    o.request_count
                ),
                (450, 110, 150, 40, 2)
            );
        }
    }

    #[test]
    fn incremental_offsets_partial_lines_truncation_symlinks_and_oversized_lines() {
        let now_ms = parse_rfc3339_epoch_ms("2027-01-02T12:00:00Z").unwrap_or(0);
        let mut fs = FakeUsageFs::new("/home/u", now_ms);
        let p = "/home/u/.claude/projects/r/a.jsonl";
        fs.put_file(
            p,
            "{\"timestamp\":\"2027-01-02T10:00:00Z\",\"message\":{\"id\":\"m1\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":50,\"output_tokens\":10}}}\n",
        );
        fs.symlinks
            .insert(PathBuf::from("/home/u/.claude/projects/r/link.jsonl"));

        let mut state = OfflineUsageRollupState::new();
        let cfg = opted_in_cfg();
        let r1 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r1.symlink_skips, 1);
        assert_eq!(r1.providers[0].input_tokens, 50);
        let bytes_after_1 = r1.bytes_read_total;
        let reads_after_1 = fs.reads.lock().unwrap_or_else(|e| e.into_inner()).len();

        // Second scan with no new bytes performs zero reads.
        let r2 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r2.bytes_read_total, bytes_after_1);
        assert_eq!(
            fs.reads.lock().unwrap_or_else(|e| e.into_inner()).len(),
            reads_after_1
        );

        // Append an incomplete trailing line without newline — deferred until completed.
        let partial = "{\"timestamp\":\"2027-01-02T10:01:00Z\",\"message\":{\"id\":\"m2\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":25,\"output_tokens\":5}}}";
        fs.append_file(p, partial);
        let r3 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r3.providers[0].input_tokens, 50);

        fs.append_file(p, "\n");
        let r4 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r4.providers[0].input_tokens, 75);
        assert_eq!(r4.providers[0].output_tokens, 15);

        // Oversized line (> 256 KiB) is skipped cleanly without blocking subsequent lines.
        let huge = format!(
            "{{\"pad\":\"{}\"}}\n",
            "x".repeat(MAX_ROLLUP_LINE_BYTES + 32)
        );
        fs.append_file(p, huge);
        fs.append_file(
            p,
            "{\"timestamp\":\"2027-01-02T10:02:00Z\",\"message\":{\"id\":\"m3\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n",
        );
        let r5 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r5.providers[0].input_tokens, 85);
        assert_eq!(r5.providers[0].lines_skipped, 1);

        // Truncate/rotate file -> resets cursor cleanly without stale double counts.
        fs.put_file(
            p,
            "{\"timestamp\":\"2027-01-02T11:00:00Z\",\"message\":{\"id\":\"m_new\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":12,\"output_tokens\":3}}}\n",
        );
        let r6 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r6.truncated_files, 1);
        assert_eq!(r6.providers[0].input_tokens, 12);
        assert_eq!(r6.providers[0].output_tokens, 3);
    }

    #[test]
    fn gemini_and_opencode_adapters_parse_safely_without_auth_reads_or_double_counts() {
        let now_ms = parse_rfc3339_epoch_ms("2027-01-02T12:00:00Z").unwrap_or(0);
        let mut fs = FakeUsageFs::new("/home/u", now_ms);
        let secret = "AIzaSySUPERSECRETKEY123456";

        // Gemini auth/settings files must NEVER be opened or parsed.
        fs.put_file(
            "/home/u/.gemini/tmp/proj/oauth_creds.json",
            format!("{{\"token\":\"{secret}\"}}"),
        );
        fs.put_file(
            "/home/u/.gemini/tmp/proj/chats/settings.json",
            format!("{{\"token\":\"{secret}\"}}"),
        );
        let gemini_path = "/home/u/.gemini/tmp/proj/chats/session-2027-01-02.json";
        fs.put_file(
            gemini_path,
            format!(
                concat!(
                    "{{\"model\":\"gemini-2.5-pro\",\"startTime\":\"2027-01-02T09:00:00Z\",\"messages\":[",
                    "{{\"content\":\"{secret}\",\"tokens\":{{\"input\":100,\"output\":40,\"cached\":15,\"thoughts\":10}}}},",
                    "{{\"model\":\"gemini-2.5-flash\",\"timestamp\":\"2027-01-02T09:05:00Z\",\"usageMetadata\":{{\"promptTokenCount\":50,\"candidatesTokenCount\":20,\"cachedContentTokenCount\":5,\"thoughtsTokenCount\":3}}}}",
                    "]}}"
                ),
                secret = secret
            ),
        );
        fs.symlinks.insert(PathBuf::from(
            "/home/u/.gemini/tmp/proj/chats/session-link.json",
        ));

        // OpenCode auth.json must NEVER be opened; user messages skipped; assistant message counted.
        fs.put_file(
            "/home/u/.local/share/opencode/auth.json",
            format!("{{\"key\":\"{secret}\"}}"),
        );
        let oc_user = "/home/u/.local/share/opencode/storage/message/msg_user.json";
        fs.put_file(
            oc_user,
            "{\"role\":\"user\",\"tokens\":{\"input\":999,\"output\":999}}",
        );
        let oc_asst = "/home/u/.local/share/opencode/storage/message/msg_asst.json";
        fs.put_file(
            oc_asst,
            format!(
                "{{\"role\":\"assistant\",\"providerID\":\"anthropic\",\"modelID\":\"claude-sonnet-4-6\",\"content\":\"{secret}\",\"time\":{{\"completed\":\"2027-01-02T10:00:00Z\"}},\"tokens\":{{\"input\":200,\"output\":60,\"reasoning\":12,\"cache\":{{\"read\":30,\"write\":8}}}}}}"
            ),
        );

        let mut state = OfflineUsageRollupState::new();
        let cfg = opted_in_cfg();
        let r1 = state.scan_incremental(&fs, &cfg);
        assert!(r1.enabled);
        assert_eq!(r1.symlink_skips, 1);

        let google = r1.providers.iter().find(|p| p.source_kind == "gemini_json");
        assert!(google.is_some());
        if let Some(g) = google {
            assert_eq!(g.provider, "google");
            assert_eq!(g.input_tokens, 150);
            assert_eq!(g.output_tokens, 60);
            assert_eq!(g.cache_read_tokens, 20);
            assert_eq!(g.reasoning_tokens, 13);
            assert_eq!(g.request_count, 2);
            assert_eq!(g.today_input_tokens, 150);
        }

        let oc = r1
            .providers
            .iter()
            .find(|p| p.source_kind == "opencode_json");
        assert!(oc.is_some());
        if let Some(o) = oc {
            assert_eq!(o.provider, "opencode-go");
            assert_eq!(o.input_tokens, 200);
            assert_eq!(o.output_tokens, 60);
            assert_eq!(o.reasoning_tokens, 12);
            assert_eq!(o.cache_read_tokens, 30);
            assert_eq!(o.cache_write_tokens, 8);
            assert_eq!(o.request_count, 1);
        }
        assert!(
            r1.models
                .iter()
                .any(|m| m.provider == "opencode-go" && m.model == "anthropic/claude-sonnet-4-6")
        );

        let reads_1 = fs.reads.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            reads_1
                .iter()
                .all(|(p, _, _)| !p.ends_with("oauth_creds.json")
                    && !p.ends_with("settings.json")
                    && !p.ends_with("auth.json"))
        );

        // Unchanged files perform zero redundant reads.
        let r2 = state.scan_incremental(&fs, &cfg);
        assert_eq!(r2.bytes_read_total, r1.bytes_read_total);
        assert_eq!(
            fs.reads.lock().unwrap_or_else(|e| e.into_inner()).len(),
            reads_1.len()
        );

        // Updating a Gemini session file re-parses without double-counting.
        fs.put_file(
            gemini_path,
            "{\"model\":\"gemini-2.5-pro\",\"startTime\":\"2027-01-02T09:00:00Z\",\"messages\":[{\"tokens\":{\"input\":120,\"output\":50,\"cached\":15,\"thoughts\":10}}]}",
        );
        let r3 = state.scan_incremental(&fs, &cfg);
        if let Some(g) = r3.providers.iter().find(|p| p.source_kind == "gemini_json") {
            assert_eq!(g.input_tokens, 120);
            assert_eq!(g.output_tokens, 50);
            assert_eq!(g.request_count, 1);
        }

        // Oversized whole-JSON file (> 2 MiB) is skipped without reading bytes.
        let big_path = "/home/u/.local/share/opencode/storage/message/msg_big.json";
        fs.put_file(big_path, vec![b'x'; MAX_ROLLUP_JSON_FILE_BYTES + 16]);
        let reads_before_big = fs.reads.lock().unwrap_or_else(|e| e.into_inner()).len();
        let r4 = state.scan_incremental(&fs, &cfg);
        assert_eq!(
            fs.reads.lock().unwrap_or_else(|e| e.into_inner()).len(),
            reads_before_big
        );
        if let Some(o) = r4
            .providers
            .iter()
            .find(|p| p.source_kind == "opencode_json")
        {
            assert_eq!(o.lines_skipped, 1);
        }

        let serialized = serde_json::to_string(&r4).unwrap_or_default();
        assert!(!serialized.contains(secret));
        assert!(r4.validate_bounds().is_ok());
    }

    #[test]
    fn kimi_and_copilot_jsonl_incremental_symlinks_and_env_overrides() {
        let mut fs = FakeUsageFs::new("/home/u", 1_767_350_400_000);
        fs.env
            .insert("KIMI_HOME".to_owned(), "/custom/kimi".to_owned());
        fs.env
            .insert("COPILOT_HOME".to_owned(), "/custom/copilot".to_owned());

        let kimi_path = "/custom/kimi/sessions/s1.jsonl";
        let kimi_link = "/custom/kimi/sessions/link.jsonl";
        fs.symlinks.insert(PathBuf::from(kimi_link));
        fs.put_file(
            kimi_path,
            concat!(
                "not-json-with-usage\n",
                "{\"model\":\"kimi-k2\",\"timestamp\":\"2027-01-02T10:00:00Z\",\"token_usage\":{\"prompt_tokens\":100,\"completion_tokens\":40,\"cached_tokens\":10,\"cache_write_tokens\":4,\"reasoning_tokens\":7}}\n",
                "{\"usage\":{\"input_tokens\":0,\"output_tokens\":0}}\n",
            ),
        );

        let copilot_path = "/custom/copilot/session-state/events.jsonl";
        fs.put_file(
            copilot_path,
            concat!(
                "{\"type\":\"assistant.usage\",\"timestamp\":\"2027-01-02T10:05:00Z\",\"data\":{\"model\":\"gpt-4.1\",\"inputTokens\":80,\"outputTokens\":20,\"cacheReadTokens\":5,\"cacheWriteTokens\":2,\"reasoningTokens\":3}}\n",
                "{\"event\":\"other\",\"data\":{\"note\":\"ignored\"}}\n",
            ),
        );

        let mut state = OfflineUsageRollupState::new();
        let cfg = opted_in_cfg();
        let r1 = state.scan_incremental(&fs, &cfg);
        assert!(r1.enabled);
        assert_eq!(r1.symlink_skips, 1);

        let kimi = r1
            .providers
            .iter()
            .find(|p| p.source_kind == "kimi_jsonl")
            .unwrap_or_else(|| panic!("missing kimi_jsonl: {:?}", r1.providers));
        assert_eq!(kimi.provider, "moonshot");
        assert_eq!(kimi.input_tokens, 100);
        assert_eq!(kimi.output_tokens, 40);
        assert_eq!(kimi.cache_read_tokens, 10);
        assert_eq!(kimi.cache_write_tokens, 4);
        assert_eq!(kimi.reasoning_tokens, 7);
        assert_eq!(kimi.request_count, 1);
        assert_eq!(kimi.lines_skipped, 1);

        let copilot = r1
            .providers
            .iter()
            .find(|p| p.source_kind == "copilot_jsonl")
            .unwrap_or_else(|| panic!("missing copilot_jsonl: {:?}", r1.providers));
        assert_eq!(copilot.provider, "github-copilot");
        assert_eq!(copilot.input_tokens, 80);
        assert_eq!(copilot.output_tokens, 20);
        assert_eq!(copilot.cache_read_tokens, 5);
        assert_eq!(copilot.cache_write_tokens, 2);
        assert_eq!(copilot.reasoning_tokens, 3);
        assert_eq!(copilot.request_count, 1);

        // Incremental append reads only new bytes and aggregates per model.
        fs.append_file(
            kimi_path,
            "{\"timestamp\":\"2027-01-02T10:10:00Z\",\"usage\":{\"input_tokens\":50,\"output_tokens\":10}}\n",
        );
        let r2 = state.scan_incremental(&fs, &cfg);
        let kimi2 = r2
            .providers
            .iter()
            .find(|p| p.source_kind == "kimi_jsonl")
            .unwrap_or_else(|| panic!("missing kimi_jsonl r2"));
        assert_eq!(kimi2.input_tokens, 150);
        assert_eq!(kimi2.output_tokens, 50);
        assert_eq!(kimi2.request_count, 2);
        assert!(
            r2.models
                .iter()
                .any(|m| m.provider == "moonshot" && m.model == "kimi-k2" && m.request_count == 2)
        );
        assert!(
            r2.models
                .iter()
                .any(|m| m.provider == "github-copilot" && m.model == "gpt-4.1")
        );
        assert!(r2.validate_bounds().is_ok());
    }
}
