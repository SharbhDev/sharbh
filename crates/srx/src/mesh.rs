#![forbid(unsafe_code)]

//! Pure-Rust CLI for the compute and inference mesh (`design/mesh.md`).
//!
//! Keeps `srx` completely free of `iroh`, `iroh-blobs`, and `rustls`.

use crate::client::{rpc_call, rpc_call_empty};
use crate::default_state_dir;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::rpc_kind::{
    CMD_MESH_DIAG, CMD_MESH_DISABLE, CMD_MESH_ENABLE, CMD_MESH_EVICT, CMD_MESH_EXPLAIN,
    CMD_MESH_LIST_PEERS, CMD_MESH_PAUSE, CMD_MESH_STATUS,
};
use srx_proto::{DonorProfile, HoldReason, MeshHopTrailer, MeshTrustTier, SocketPlane};
use std::path::{Component, Path, PathBuf};

/// Maximum pause duration accepted by `srx mesh pause --for` (`24 h`).
pub const MAX_PAUSE_DURATION_SECS: u64 = 86_400;

const MAX_MESH_IDENT_BYTES: usize = 256;
const MAX_TENSOR_SOCK_PATH_BYTES: usize = 4_096;
const MAX_DIAG_JSON_DEPTH: usize = 64;

const fn is_invisible_format(ch: char) -> bool {
    srx_proto::is_invisible_format(ch)
        || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_windows_reserved_stem(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn strip_ansi_and_invisibles(raw: &str, strip_controls: bool) -> String {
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
                if is_invisible_format(ch) {
                    continue;
                }
                if strip_controls && ch.is_control() {
                    continue;
                }
                if !strip_controls && ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
                    continue;
                }
                out.push(ch);
            }
        }
    }
    out
}

fn validate_mesh_ident<'a>(label: &str, raw: &'a str) -> Result<&'a str, String> {
    if raw.is_empty()
        || raw.len() > MAX_MESH_IDENT_BYTES
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(format!(
            "invalid {label}: must be 1..={MAX_MESH_IDENT_BYTES} trimmed bytes without control or invisible characters"
        ));
    }
    Ok(raw)
}

fn validate_tensor_sock(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw.len() > MAX_TENSOR_SOCK_PATH_BYTES
        || raw.trim_start().starts_with('-')
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        || path.components().any(|c| match c {
            Component::ParentDir => true,
            Component::Normal(seg) => seg.to_str().is_some_and(is_windows_reserved_stem),
            _ => false,
        })
    {
        return Err(format!(
            "invalid --tensor-sock '{}': empty, oversized, leading '-', control/invisible chars, reserved device name, or '..' traversal rejected",
            path.display()
        ));
    }
    Ok(())
}

fn redact_json_value(
    value: &serde_json::Value,
    matcher: &LinearSecretMatcher,
    depth: usize,
) -> Result<serde_json::Value, String> {
    if depth > MAX_DIAG_JSON_DEPTH {
        return Err(format!(
            "mesh diag JSON exceeds maximum nesting depth ({MAX_DIAG_JSON_DEPTH})"
        ));
    }
    match value {
        serde_json::Value::String(text) => {
            let cleaned = strip_ansi_and_invisibles(text, false);
            let (redacted, _) = matcher.redact(&cleaned);
            Ok(serde_json::Value::String(redacted))
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(redact_json_value(item, matcher, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_key = strip_ansi_and_invisibles(k, true);
                let (redacted_key, _) = matcher.redact(&clean_key);
                let redacted_val = redact_json_value(v, matcher, depth + 1)?;
                out.insert(redacted_key, redacted_val);
            }
            Ok(serde_json::Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Subcommands under `srx mesh` (`design/mesh.md`).
#[derive(Debug, Subcommand)]
pub enum MeshCommand {
    /// Print zero-config defaults and onboarding instructions for compute mesh.
    Setup {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Enable compute mesh on the resident daemon (blocked under AirgapLocal).
    Enable {
        #[arg(long)]
        enable_tensor: bool,
        #[arg(long)]
        tensor_sock: Option<PathBuf>,
        #[arg(long)]
        spec_sock: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Disable compute mesh and stop any active `srx-mesh` worker (`0 MiB` RSS).
    Disable {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List paired mesh peers and their trust capabilities.
    Peers {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show live compute mesh status, relay bytes today, and active leases.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Pause donor participation for a bounded duration (e.g. `2h`, `30m`, `90s`).
    Pause {
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Evict active guest leases and trigger the `60 s` donor cooldown.
    Evict {
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Explain routing hops, timings, and any hold reason for `job_id`.
    Explain {
        job_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export redacted diagnostics for `trace_id` without altering `DiagBundleV1`.
    Diag {
        trace_id: String,
        #[arg(long)]
        allow_relay_bulk: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// JSON view emitted by `srx mesh status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshStatusView {
    pub enabled: bool,
    pub donor_profile: DonorProfile,
    pub paused_until_ns: Option<i64>,
    pub relay_utc_day: String,
    pub relay_bytes_today: u64,
    pub active_leases: usize,
    pub paired_peers: usize,
}

/// JSON view emitted by `srx mesh explain <job_id> --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshExplainView {
    pub job_id: String,
    pub trace_id: String,
    pub hops: Vec<MeshHopTrailer>,
    pub hold_reason: Option<HoldReason>,
}

/// Parses a bounded pause duration such as `90s`, `30m`, or `2h` (`1..=86_400 s`).
pub fn parse_pause_duration_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("pause duration must not be empty".to_owned());
    }
    let (digits, mult) = if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60u64)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1u64)
    } else {
        (trimmed, 1u64)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid pause duration '{trimmed}'"));
    }
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid pause duration '{trimmed}'"))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| format!("pause duration overflow '{trimmed}'"))?;
    if secs == 0 || secs > MAX_PAUSE_DURATION_SECS {
        return Err(format!(
            "pause duration must be 1..={MAX_PAUSE_DURATION_SECS} seconds (got {secs}s)"
        ));
    }
    Ok(secs)
}

/// Validates `--trust personal|team` and `--capabilities compute,infer` flags for `srx pair create`.
pub fn parse_pair_mesh_flags(
    trust: Option<&str>,
    capabilities: Option<&str>,
) -> Result<Option<(MeshTrustTier, bool, bool)>, String> {
    if trust.is_none() && capabilities.is_none() {
        return Ok(None);
    }
    let tier = match trust.unwrap_or("personal") {
        "personal" => MeshTrustTier::PersonalFleet,
        "team" => MeshTrustTier::TeamPeer,
        other => {
            return Err(format!(
                "invalid --trust value '{other}': expected 'personal' or 'team'"
            ));
        }
    };
    let mut allow_compute = false;
    let mut allow_infer = false;
    match capabilities {
        Some(raw) => {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match part {
                    "compute" => allow_compute = true,
                    "infer" => allow_infer = true,
                    other => {
                        return Err(format!(
                            "invalid --capabilities token '{other}': expected 'compute' or 'infer'"
                        ));
                    }
                }
            }
            if !allow_compute && !allow_infer {
                return Err(
                    "--capabilities must include at least one of 'compute' or 'infer'".to_owned(),
                );
            }
        }
        None => {
            allow_infer = true;
            allow_compute = tier == MeshTrustTier::PersonalFleet;
        }
    }
    Ok(Some((tier, allow_compute, allow_infer)))
}

fn emit_json_or_text<T: Serialize>(value: &T, json: bool, text: &str) -> Result<(), String> {
    if json {
        let out = serde_json::to_string_pretty(value)
            .map_err(|e| format!("encode mesh json output: {e}"))?;
        println!("{out}");
    } else {
        println!("{text}");
    }
    Ok(())
}

/// Dispatches `srx mesh <subcommand>` cleanly against the resident `srxd` daemon.
pub fn cmd_mesh(cmd: MeshCommand) -> Result<(), String> {
    match cmd {
        MeshCommand::Setup { state_dir: _, json } => {
            let val = serde_json::json!({
                "enabled_by_default": false,
                "idle_rss_disabled_mib": 0,
                "edit_predict_warm_ttft_ms": 250,
                "private_scope_default": "local-only",
                "relay_transfer_cap_mib": 16,
                "relay_daily_cap_mib": 256,
                "pair_example": "srx pair create --trust personal --capabilities compute,infer",
                "enable_example": "srx mesh enable",
            });
            emit_json_or_text(
                &val,
                json,
                "Compute mesh setup (default off, 0 MiB idle RSS, <= 250 ms warm EditPredict TTFT):\n  private_scope: local-only\n  relay caps:    16 MiB/transfer, 256 MiB/UTC day\n  next:          srx pair create --trust personal --capabilities compute,infer\n  then:          srx mesh enable",
            )
        }
        MeshCommand::Enable {
            enable_tensor,
            tensor_sock,
            spec_sock,
            state_dir,
            json,
        } => {
            if tensor_sock.is_some() && !enable_tensor {
                return Err("--tensor-sock requires --enable-tensor".to_owned());
            }
            if let Some(sock) = tensor_sock.as_deref() {
                validate_tensor_sock(sock)?;
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value = if enable_tensor || spec_sock.is_some() {
                let payload = serde_json::json!({
                    "enable_tensor": enable_tensor,
                    "tensor_sock": tensor_sock.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "spec_sock": spec_sock.as_ref().map(|p| p.to_string_lossy().into_owned()),
                });
                rpc_call(&dir, SocketPlane::Client, CMD_MESH_ENABLE, &payload)?
            } else {
                rpc_call_empty(&dir, SocketPlane::Client, CMD_MESH_ENABLE)?
            };
            let text = match spec_sock {
                Some(ref p) => format!("compute mesh enabled (spec_sock={})", p.display()),
                None => "compute mesh enabled".to_owned(),
            };
            emit_json_or_text(&resp, json, &text)
        }
        MeshCommand::Disable { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_MESH_DISABLE)?;
            emit_json_or_text(&resp, json, "compute mesh disabled (0 MiB idle RSS)")
        }
        MeshCommand::Peers { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_MESH_LIST_PEERS)?;
            let count = resp
                .get("peers")
                .and_then(|v| v.as_array())
                .map_or(0, Vec::len);
            let mut lines = vec![format!("mesh peers={count}")];
            if let Some(peers) = resp.get("peers").and_then(|v| v.as_array()) {
                for peer in peers {
                    let short = strip_ansi_and_invisibles(
                        peer.get("peer_short_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown"),
                        true,
                    );
                    let tier = peer.get("trust_tier").and_then(|v| v.as_u64()).unwrap_or(0);
                    let online = peer
                        .get("online")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    lines.push(format!("{short} tier={tier} online={online}"));
                }
            }
            emit_json_or_text(&resp, json, &lines.join("\n"))
        }
        MeshCommand::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let view: MeshStatusView = rpc_call_empty(&dir, SocketPlane::Client, CMD_MESH_STATUS)?;
            emit_json_or_text(
                &view,
                json,
                &format!(
                    "mesh enabled={} profile={:?} peers={} active_leases={} relay_bytes_today={}",
                    view.enabled,
                    view.donor_profile,
                    view.paired_peers,
                    view.active_leases,
                    view.relay_bytes_today
                ),
            )
        }
        MeshCommand::Pause {
            duration,
            state_dir,
            json,
        } => {
            let duration_secs = parse_pause_duration_secs(&duration)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MESH_PAUSE,
                &serde_json::json!({ "duration_secs": duration_secs }),
            )?;
            emit_json_or_text(&resp, json, &format!("donor paused for {duration_secs}s"))
        }
        MeshCommand::Evict {
            peer,
            state_dir,
            json,
        } => {
            if let Some(p) = peer.as_deref() {
                validate_mesh_ident("peer", p)?;
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MESH_EVICT,
                &serde_json::json!({ "peer": peer }),
            )?;
            emit_json_or_text(&resp, json, "evicted guest leases (60s cooldown active)")
        }
        MeshCommand::Explain {
            job_id,
            state_dir,
            json,
        } => {
            validate_mesh_ident("job_id", &job_id)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let view: MeshExplainView = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MESH_EXPLAIN,
                &serde_json::json!({ "job_id": job_id }),
            )?;
            emit_json_or_text(
                &view,
                json,
                &format!(
                    "job={} hops={} hold={:?}",
                    view.job_id,
                    view.hops.len(),
                    view.hold_reason
                ),
            )
        }
        MeshCommand::Diag {
            trace_id,
            allow_relay_bulk,
            state_dir,
            json,
        } => {
            validate_mesh_ident("trace_id", &trace_id)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let raw: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MESH_DIAG,
                &serde_json::json!({ "trace_id": trace_id, "allow_relay_bulk": allow_relay_bulk }),
            )?;
            let matcher = LinearSecretMatcher::new();
            let redacted = redact_json_value(&raw, &matcher, 0)?;
            emit_json_or_text(
                &redacted,
                json,
                &format!("mesh diag trace={trace_id} (redacted)"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_json_value_scrubs_ansi_and_nested_secrets_without_raw_fallback() -> Result<(), String>
    {
        let matcher = LinearSecretMatcher::new();
        let raw = serde_json::json!({
            "msg": "quote \" and token ghp_\x1b[31m1234567890abcdefghij1234567890123456\x1b[0m",
            "nested": [
                { "ghp_1234567890abcdefghij1234567890123456": "ok\u{202E}" }
            ]
        });
        let redacted = redact_json_value(&raw, &matcher, 0)?;
        let out = serde_json::to_string(&redacted).map_err(|e| e.to_string())?;
        assert!(!out.contains("ghp_1234567890"));
        assert!(!out.contains("\x1b[31m"));
        assert!(!out.contains('\u{202E}'));
        Ok(())
    }

    #[test]
    fn pause_duration_and_mesh_inputs_reject_malformed_values() {
        assert!(parse_pause_duration_secs("+10s").is_err());
        assert!(parse_pause_duration_secs("0s").is_err());
        assert_eq!(parse_pause_duration_secs("30m"), Ok(1_800));

        assert!(validate_mesh_ident("trace_id", "").is_err());
        assert!(validate_mesh_ident("trace_id", " trace-1 ").is_err());
        assert!(validate_mesh_ident("trace_id", "trace\x1b[31m").is_err());
        assert!(validate_mesh_ident("trace_id", "trace\u{202E}").is_err());
        assert!(validate_mesh_ident("trace_id", "trace\u{0600}").is_err());
        assert!(validate_mesh_ident("trace_id", "trace\u{FE0F}").is_err());
        assert!(validate_mesh_ident("trace_id", "trace\u{E0100}").is_err());
        assert!(validate_mesh_ident("trace_id", "trace-123").is_ok());

        assert!(validate_tensor_sock(Path::new("")).is_err());
        assert!(validate_tensor_sock(Path::new("   \t  ")).is_err());
        assert!(validate_tensor_sock(Path::new("../evil.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("-evil.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("  -evil.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("a\u{0600}.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("a\u{180B}.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("a\u{FE0F}.sock")).is_err());
        assert!(validate_tensor_sock(Path::new("a\u{E0100}.sock")).is_err());
        for reserved in ["CON", "NUL.sock", "COM0.sock", "LPT9.sock", "CONIN$.sock"] {
            assert!(
                validate_tensor_sock(Path::new(reserved)).is_err(),
                "expected reserved rejection for {reserved}"
            );
        }
        let oversized = format!("/tmp/{}.sock", "a".repeat(MAX_TENSOR_SOCK_PATH_BYTES));
        assert!(validate_tensor_sock(Path::new(&oversized)).is_err());
        assert!(validate_tensor_sock(Path::new("/tmp/tensor.sock")).is_ok());
    }
}
