//! Bounded local usage log parsers with `LinearSecretMatcher` redaction (`FF-032`).

use crate::{AgentError, cached_secret_matcher};
use serde::{Deserialize, Serialize};
use srx_policy::SecretMatcher;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

/// Maximum local usage log file size read by [`parse_usage_log_file`] (`4 MiB`).
pub const MAX_USAGE_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum NDJSON lines parsed from one usage log.
pub const MAX_USAGE_LINES: usize = 10_000;
/// Maximum byte length of one NDJSON line.
pub const MAX_USAGE_LINE_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 byte length of a stored redacted summary.
pub const MAX_USAGE_SUMMARY_BYTES: usize = 512;
/// Maximum UTF-8 byte length of `session_key` and `model_id` fields.
pub const MAX_USAGE_FIELD_BYTES: usize = 256;
const MAX_USAGE_COST_USD: f64 = 1_000_000.0;
const MAX_USAGE_COST_MICROS: u64 = 1_000_000_000_000;

/// Supported external CLI source tools for local usage logs (`FF-032`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UsageSourceTool {
    Claude,
    Codex,
    OpenCode,
    Muse,
}

impl UsageSourceTool {
    /// Returns the canonical lowercase tool name stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Muse => "muse",
        }
    }
}

/// One redacted, normalized local usage event parsed from NDJSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUsageEvent {
    pub source_tool: UsageSourceTool,
    pub session_key: String,
    pub model_id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub estimated_usd_micros: u64,
    pub redacted_summary: String,
    pub recorded_ns: i64,
}

/// Aggregated usage totals for one `(source_tool, model_id)` pair.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageTotals {
    pub event_count: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub estimated_usd_micros: u64,
}

/// Summary returned by [`parse_usage_log_str`] and [`parse_usage_log_file`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageParseReport {
    pub events: Vec<ParsedUsageEvent>,
    pub totals: BTreeMap<(String, String), UsageTotals>,
    pub lines_scanned: usize,
    pub lines_skipped: usize,
    pub secrets_redacted: u32,
    pub truncated: bool,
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

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn strip_controls_and_invisible(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_or_bidi(*c))
        .collect()
}

fn sanitize_bounded_field(input: &str, max_bytes: usize) -> String {
    let cleaned = strip_controls_and_invisible(input);
    truncate_utf8(&cleaned, max_bytes)
}

fn pick_u64(val: &serde_json::Value, pointers: &[&str]) -> u64 {
    for ptr in pointers {
        if let Some(n) = val.pointer(ptr).and_then(serde_json::Value::as_u64) {
            return n;
        }
    }
    0
}

fn pick_i64(val: &serde_json::Value, pointers: &[&str]) -> i64 {
    for ptr in pointers {
        if let Some(n) = val.pointer(ptr).and_then(serde_json::Value::as_i64) {
            return n;
        }
    }
    0
}

fn pick_str<'a>(val: &'a serde_json::Value, pointers: &[&str]) -> Option<&'a str> {
    for ptr in pointers {
        if let Some(s) = val.pointer(ptr).and_then(serde_json::Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn pick_cost_micros(val: &serde_json::Value) -> u64 {
    if let Some(micros) = val
        .pointer("/cost_micro_usd")
        .or_else(|| val.pointer("/estimated_usd_micros"))
        .and_then(serde_json::Value::as_u64)
        && micros <= MAX_USAGE_COST_MICROS
    {
        return micros;
    }
    if let Some(usd) = val
        .pointer("/cost_usd")
        .or_else(|| val.pointer("/cost"))
        .and_then(serde_json::Value::as_f64)
        && usd.is_finite()
        && (0.0..=MAX_USAGE_COST_USD).contains(&usd)
    {
        return (usd * 1_000_000.0).round() as u64;
    }
    0
}

/// Parses bounded NDJSON local usage logs for `source` and redacts all secrets.
pub fn parse_usage_log_str(source: UsageSourceTool, content: &str) -> UsageParseReport {
    let matcher = cached_secret_matcher();
    let mut report = UsageParseReport::default();

    for raw_line in content.lines() {
        if report.lines_scanned >= MAX_USAGE_LINES {
            report.truncated = true;
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        report.lines_scanned = report.lines_scanned.saturating_add(1);
        if line.len() > MAX_USAGE_LINE_BYTES {
            report.lines_skipped = report.lines_skipped.saturating_add(1);
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            report.lines_skipped = report.lines_skipped.saturating_add(1);
            continue;
        };
        if !val.is_object() {
            report.lines_skipped = report.lines_skipped.saturating_add(1);
            continue;
        }

        let (input_tokens, output_tokens, cache_read_tokens) = match source {
            UsageSourceTool::Claude => (
                pick_u64(
                    &val,
                    &[
                        "/usage/input_tokens",
                        "/message/usage/input_tokens",
                        "/input_tokens",
                    ],
                ),
                pick_u64(
                    &val,
                    &[
                        "/usage/output_tokens",
                        "/message/usage/output_tokens",
                        "/output_tokens",
                    ],
                ),
                pick_u64(
                    &val,
                    &[
                        "/usage/cache_read_input_tokens",
                        "/message/usage/cache_read_input_tokens",
                        "/cache_read_tokens",
                    ],
                ),
            ),
            UsageSourceTool::Codex => (
                pick_u64(
                    &val,
                    &[
                        "/usage/prompt_tokens",
                        "/usage/input_tokens",
                        "/input_tokens",
                    ],
                ),
                pick_u64(
                    &val,
                    &[
                        "/usage/completion_tokens",
                        "/usage/output_tokens",
                        "/output_tokens",
                    ],
                ),
                pick_u64(
                    &val,
                    &[
                        "/usage/cached_tokens",
                        "/usage/cache_read_tokens",
                        "/cache_read_tokens",
                    ],
                ),
            ),
            UsageSourceTool::OpenCode => (
                pick_u64(
                    &val,
                    &["/tokens/input", "/usage/input_tokens", "/input_tokens"],
                ),
                pick_u64(
                    &val,
                    &["/tokens/output", "/usage/output_tokens", "/output_tokens"],
                ),
                pick_u64(
                    &val,
                    &[
                        "/tokens/cache_read",
                        "/usage/cache_read_tokens",
                        "/cache_read_tokens",
                    ],
                ),
            ),
            UsageSourceTool::Muse => (
                pick_u64(
                    &val,
                    &[
                        "/metrics/input_tokens",
                        "/usage/input_tokens",
                        "/input_tokens",
                    ],
                ),
                pick_u64(
                    &val,
                    &[
                        "/metrics/output_tokens",
                        "/usage/output_tokens",
                        "/output_tokens",
                    ],
                ),
                pick_u64(&val, &["/metrics/cache_read_tokens", "/cache_read_tokens"]),
            ),
        };

        let raw_session = pick_str(
            &val,
            &[
                "/session_id",
                "/session_key",
                "/conversation_id",
                "/thread_id",
            ],
        )
        .unwrap_or("unknown-session");
        let raw_model =
            pick_str(&val, &["/model", "/model_id", "/message/model"]).unwrap_or("unknown-model");
        let raw_summary = pick_str(&val, &["/summary", "/note", "/message/content"]).unwrap_or("");
        let recorded_ns = pick_i64(&val, &["/recorded_ns", "/timestamp_ns", "/ts_ns"]);
        let estimated_usd_micros = pick_cost_micros(&val);

        let clean_session_in = strip_controls_and_invisible(raw_session);
        let clean_model_in = strip_controls_and_invisible(raw_model);
        let clean_summary_in = strip_controls_and_invisible(raw_summary);
        let (raw_session_redacted, c1) = matcher.redact(&clean_session_in);
        let (raw_model_redacted, c2) = matcher.redact(&clean_model_in);
        let (clean_summary, c3) = matcher.redact(&clean_summary_in);
        let session_trimmed = raw_session_redacted.trim();
        let session_key = if session_trimmed.is_empty() {
            "unknown-session".to_owned()
        } else {
            sanitize_bounded_field(session_trimmed, MAX_USAGE_FIELD_BYTES)
        };
        let model_trimmed = raw_model_redacted.trim();
        let model_id = if model_trimmed.is_empty() {
            "unknown-model".to_owned()
        } else {
            sanitize_bounded_field(model_trimmed, MAX_USAGE_FIELD_BYTES)
        };
        let redacted_summary = sanitize_bounded_field(&clean_summary, MAX_USAGE_SUMMARY_BYTES);
        report.secrets_redacted = report
            .secrets_redacted
            .saturating_add(c1)
            .saturating_add(c2)
            .saturating_add(c3);

        let key = (source.as_str().to_owned(), model_id.clone());
        let entry = report.totals.entry(key).or_default();
        entry.event_count = entry.event_count.saturating_add(1);
        entry.input_tokens = entry.input_tokens.saturating_add(input_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(output_tokens);
        entry.cache_read_tokens = entry.cache_read_tokens.saturating_add(cache_read_tokens);
        entry.estimated_usd_micros = entry
            .estimated_usd_micros
            .saturating_add(estimated_usd_micros);

        report.events.push(ParsedUsageEvent {
            source_tool: source,
            session_key,
            model_id,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            estimated_usd_micros,
            redacted_summary,
            recorded_ns,
        });
    }

    report
}

/// Reads and parses a regular non-symlink local usage log capped at [`MAX_USAGE_LOG_BYTES`].
pub fn parse_usage_log_file(
    source: UsageSourceTool,
    path: &Path,
) -> Result<UsageParseReport, AgentError> {
    let pre_meta = std::fs::symlink_metadata(path).map_err(|e| AgentError::PolicyDenied {
        reason: format!("cannot inspect usage log '{}': {e}", path.display()),
    })?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(AgentError::PolicyDenied {
            reason: "usage log path must be a regular non-symlink file".to_owned(),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| AgentError::PolicyDenied {
        reason: format!("cannot open usage log '{}': {e}", path.display()),
    })?;
    let meta = file.metadata().map_err(|e| AgentError::PolicyDenied {
        reason: format!("cannot inspect usage log '{}': {e}", path.display()),
    })?;
    if !meta.file_type().is_file() {
        return Err(AgentError::PolicyDenied {
            reason: "usage log path must be a regular non-symlink file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(AgentError::PolicyDenied {
                reason: "usage log changed between stat and open".to_owned(),
            });
        }
    }
    if meta.len() > MAX_USAGE_LOG_BYTES {
        return Err(AgentError::PolicyDenied {
            reason: format!(
                "usage log exceeds {} B cap ({} B)",
                MAX_USAGE_LOG_BYTES,
                meta.len()
            ),
        });
    }
    let mut bytes = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(MAX_USAGE_LOG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("cannot read usage log '{}': {e}", path.display()),
        })?;
    if bytes.len() as u64 > MAX_USAGE_LOG_BYTES {
        return Err(AgentError::PolicyDenied {
            reason: "usage log grew past 4 MiB cap".to_owned(),
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| AgentError::PolicyDenied {
        reason: "usage log must be valid UTF-8".to_owned(),
    })?;
    Ok(parse_usage_log_str(source, &text))
}

#[cfg(all(test, unix))]
mod batch_ag_tests {
    use super::*;

    #[test]
    fn parse_usage_log_file_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-agent-usage-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let real = dir.join("usage.jsonl");
        std::fs::write(&real, b"").unwrap_or_else(|e| panic!("write usage: {e}"));
        let link = dir.join("usage-link.jsonl");
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(parse_usage_log_file(UsageSourceTool::Claude, &link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod usage_hardening_tests {
    use super::*;

    #[test]
    fn parse_usage_log_str_strips_invisibles_before_redact_and_caps_cost_micros() {
        let log = concat!(
            "{\"session_id\":\"\u{200B}\u{202E}  \",\"model\":\"\u{E0061}\",",
            "\"summary\":\"token ghp_\u{200B}abcdefghijklmnopqrstuvwxyz1234567890\",",
            "\"cost_micro_usd\":18446744073709551615,\"input_tokens\":10}\n",
            "{\"session_id\":\"sess-1\",\"model\":\"claude-4\",",
            "\"cost_micro_usd\":42500,\"output_tokens\":25}\n"
        );
        let report = parse_usage_log_str(UsageSourceTool::Claude, log);
        assert_eq!(report.events.len(), 2);
        assert!(report.secrets_redacted >= 1);
        assert_eq!(report.events[0].session_key, "unknown-session");
        assert_eq!(report.events[0].model_id, "unknown-model");
        assert!(!report.events[0].redacted_summary.contains("ghp_"));
        assert!(!report.events[0].redacted_summary.contains('\u{200B}'));
        assert_eq!(report.events[0].estimated_usd_micros, 0);
        assert_eq!(report.events[1].estimated_usd_micros, 42_500);
    }
}
