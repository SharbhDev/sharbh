//! `CUJ 1` live chat, steer, verify-before-apply, restore points, and worktree leases.

use crate::{DaemonError, DaemonRuntime};
use serde::Deserialize;
use srx_kernel::{BreakerLedger, CampaignId, MicroUsd, PortLeaseRegistry, TaskId};
use srx_policy::{SecretMatcher, is_protected_path};
use srx_proto::{EgressTier, SessionId, WorktreeCreateReq};
use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const AGENT_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_STEER_BYTES: usize = 4_096;
const MAX_CUJ1_SMALL_FILE_BYTES: u64 = 64 * 1024;
const MAX_CUJ1_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CUJ1_HISTORY_TURNS: usize = 24;
const MAX_CUJ1_HISTORY_BYTES: usize = 64 * 1024;
const CUJ1_STREAM_POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Result of one live `CUJ 1` agent turn, including live streaming telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cuj1TurnOutput {
    pub assistant_text: String,
    pub streamed_live: bool,
    pub ttft_ms: u64,
}

fn validate_session_workspace_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4_096
        || trimmed
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return None;
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() || !path.is_dir() {
        return None;
    }
    let canon = fs::canonicalize(path).ok()?;
    canon.parent()?;
    for env_key in ["HOME", "USERPROFILE"] {
        if let Some(home_val) = std::env::var_os(env_key)
            && !home_val.is_empty()
            && let Ok(home_canon) = fs::canonicalize(Path::new(&home_val))
            && canon == home_canon
        {
            return None;
        }
    }
    Some(canon)
}

struct SecondaryWorktreeGuard {
    repo_root: PathBuf,
    worktree_path: PathBuf,
}

impl Drop for SecondaryWorktreeGuard {
    fn drop(&mut self) {
        let wt_str = self.worktree_path.to_string_lossy().into_owned();
        let _ = git_output(&self.repo_root, &["worktree", "remove", "--force", &wt_str]);
        let _ = fs::remove_dir_all(&self.worktree_path);
    }
}

fn is_read_only_agent_mode(mode: &str) -> bool {
    matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "plan" | "explore"
    )
}

/// Fixed marker that records how many earlier chat messages the history file omits.
///
/// The text is daemon-authored and holds no model output. It carries only a count.
fn cuj1_history_marker(omitted: usize) -> String {
    format!(
        "[srxd note: {omitted} earlier message(s) are not shown to keep the chat within limits.]"
    )
}

/// Fixed mark appended when the first task message alone is larger than the byte limit.
const CUJ1_HISTORY_CUT_MARK: &str = " […earlier text cut to fit]";

/// Returns the serialized byte cost of one history item, plus one separator byte.
fn cuj1_history_item_len(role: &str, content: &str) -> usize {
    let item = serde_json::json!({ "role": role, "content": content });
    serde_json::to_vec(&item).map_or(usize::MAX, |b| b.len() + 1)
}

/// Clamps one history entry so its serialized cost fits `budget`, cutting on a char
/// boundary and appending a fixed mark. Returns the content unchanged when it fits.
fn cuj1_clamp_history_entry(role: &str, content: &str, budget: usize) -> String {
    if cuj1_history_item_len(role, content) <= budget {
        return content.to_owned();
    }
    let mut end = content.len();
    loop {
        while end > 0 && !content.is_char_boundary(end) {
            end -= 1;
        }
        let mut candidate = String::with_capacity(end + CUJ1_HISTORY_CUT_MARK.len());
        candidate.push_str(&content[..end]);
        candidate.push_str(CUJ1_HISTORY_CUT_MARK);
        let len = cuj1_history_item_len(role, &candidate);
        if len <= budget || end == 0 {
            return candidate;
        }
        let step = (len - budget).max(1);
        end = end.saturating_sub(step);
    }
}

fn write_cuj1_history_file(
    dir: &Path,
    history: &[(String, String)],
) -> Result<Option<PathBuf>, DaemonError> {
    let path = dir.join("history.json");
    if history.is_empty() {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "cuj1 history");
        return Ok(None);
    }
    let matcher = srx_policy::LinearSecretMatcher::new();

    // Scrub secrets and keep only non-empty user and assistant turns, in order.
    let mut norm: Vec<(&'static str, String)> = Vec::new();
    for (raw_role, raw_content) in history.iter() {
        let role = match raw_role.trim().to_ascii_lowercase().as_str() {
            "user" => "user",
            "assistant" => "assistant",
            _ => continue,
        };
        let (scrubbed, _) = matcher.redact(raw_content);
        if scrubbed.trim().is_empty() {
            continue;
        }
        norm.push((role, scrubbed));
    }
    if norm.is_empty() {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "cuj1 history");
        return Ok(None);
    }

    // Count the newest turns that fit the turn and byte limits (the recent window).
    let select_window = |turn_cap: usize, mut used: usize| -> usize {
        let mut count = 0usize;
        for (role, content) in norm.iter().rev() {
            if count >= turn_cap {
                break;
            }
            let len = cuj1_history_item_len(role, content);
            if used.saturating_add(len) > MAX_CUJ1_HISTORY_BYTES {
                break;
            }
            used = used.saturating_add(len);
            count += 1;
        }
        count
    };

    let window = select_window(MAX_CUJ1_HISTORY_TURNS, 2);
    let first_user = norm.iter().position(|(role, _)| *role == "user");
    let start = norm.len() - window;
    // Pin the first task message only when the recent window drops it.
    let pin = first_user.filter(|&fu| fu < start);

    let mut selected: Vec<serde_json::Value> = Vec::new();
    if let Some(fu) = pin {
        // Reserve one slot for the pinned task and one for the marker inside the limits.
        let pin_role = norm[fu].0;
        let marker_guess = cuj1_history_item_len("assistant", &cuj1_history_marker(norm.len()));
        let pin_budget = MAX_CUJ1_HISTORY_BYTES.saturating_sub(4 + marker_guess);
        let pin_content = cuj1_clamp_history_entry(pin_role, &norm[fu].1, pin_budget);
        let pin_len = cuj1_history_item_len(pin_role, &pin_content);
        let window = select_window(
            MAX_CUJ1_HISTORY_TURNS.saturating_sub(2),
            2 + pin_len + marker_guess,
        );
        let omitted = norm.len().saturating_sub(1 + window);
        selected.push(serde_json::json!({ "role": pin_role, "content": pin_content }));
        if omitted > 0 {
            selected.push(
                serde_json::json!({ "role": "assistant", "content": cuj1_history_marker(omitted) }),
            );
        }
        for (role, content) in &norm[norm.len() - window..] {
            selected.push(serde_json::json!({ "role": role, "content": content }));
        }
    } else {
        for (role, content) in &norm[start..] {
            selected.push(serde_json::json!({ "role": role, "content": content }));
        }
    }

    let bytes = serde_json::to_vec(&selected).map_err(|e| DaemonError::Io(e.to_string()))?;
    write_regular_atomic(&path, &bytes, "cuj1 history")?;
    Ok(Some(path))
}

fn emit_cuj1_text_delta(runtime: &DaemonRuntime, session_id: &str, turn_id: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let ev = srx_proto::ChatStreamEvent {
        seq: 0,
        session_id: session_id.to_owned(),
        turn_id: turn_id.to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind: srx_proto::ChatStreamEventKind::TextDelta {
            text: text.to_owned(),
        },
    };
    if let Ok(json) = serde_json::to_string(&ev) {
        let _ = runtime.publish_daemon_event("chat", json);
    }
}

fn emit_cuj1_approval_required(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    approval_id: &str,
    summary: &str,
) {
    let ev = srx_proto::ChatStreamEvent {
        seq: 0,
        session_id: session_id.to_owned(),
        turn_id: turn_id.to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind: srx_proto::ChatStreamEventKind::ApprovalRequired {
            approval_id: approval_id.to_owned(),
            summary: summary.to_owned(),
        },
    };
    if let Ok(json) = serde_json::to_string(&ev) {
        let _ = runtime.publish_daemon_event("chat", json);
    }
}

const MAX_CUJ1_APPROVAL_REQ_BYTES: u64 = 32 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cuj1ApprovalReqWire {
    request_seq: u64,
    tool_name: String,
    action: String,
    resource_type: String,
    resource_id: String,
    action_risk: String,
    #[allow(dead_code)]
    reason: String,
    command_preview: String,
    #[allow(dead_code)]
    tainted: bool,
}

struct Cuj1ApprovalBridge {
    approval_dir: PathBuf,
    in_flight: Option<(u64, String)>,
}

impl Cuj1ApprovalBridge {
    fn new(approval_dir: PathBuf) -> Self {
        Self {
            approval_dir,
            in_flight: None,
        }
    }

    fn dir(&self) -> &Path {
        &self.approval_dir
    }

    fn prepare_dir(&self) -> Result<(), DaemonError> {
        match fs::symlink_metadata(&self.approval_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(DaemonError::Io(format!(
                        "refusing symlinked approval dir {}",
                        self.approval_dir.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(DaemonError::Io(format!(
                        "approval path is not a directory: {}",
                        self.approval_dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.approval_dir)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
            }
            Err(err) => return Err(DaemonError::Io(err.to_string())),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.approval_dir, fs::Permissions::from_mode(0o700));
        }
        if let Ok(entries) = fs::read_dir(&self.approval_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (name.starts_with("req-") || name.starts_with("res-"))
                    && (name.ends_with(".json") || name.ends_with(".json.tmp"))
                {
                    let _ = srx_sys::remove_regular_file_nofollow(&path, "cuj1 approval");
                }
            }
        }
        Ok(())
    }

    fn write_decision(&self, seq: u64, decision: &str) {
        let path = self.approval_dir.join(format!("res-{seq}.json"));
        let Ok(bytes) = serde_json::to_vec(&serde_json::json!({ "decision": decision })) else {
            return;
        };
        if write_regular_atomic(&path, &bytes, "cuj1 approval").is_ok() {
            #[cfg(unix)]
            let _ = srx_sys::harden_regular_file_mode_0600(&path, "cuj1-approval-res");
        }
    }

    fn poll(&mut self, runtime: &DaemonRuntime, session_id: &str, turn_id: &str) {
        if let Some((seq, approval_id)) = self.in_flight.clone() {
            let Ok(list) = runtime.orch.approval_list() else {
                return;
            };
            match list
                .iter()
                .find(|rec| rec.id == approval_id)
                .map(|rec| rec.status.as_str())
            {
                Some("pending") => {}
                Some("allowed") => {
                    self.write_decision(seq, "allow_once");
                    self.in_flight = None;
                }
                Some(_) | None => {
                    self.write_decision(seq, "deny");
                    self.in_flight = None;
                }
            }
            return;
        }
        let Ok(entries) = fs::read_dir(&self.approval_dir) else {
            return;
        };
        let mut next: Option<(u64, PathBuf)> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(seq_str) = name
                .strip_prefix("req-")
                .and_then(|s| s.strip_suffix(".json"))
            else {
                continue;
            };
            let Ok(seq) = seq_str.parse::<u64>() else {
                continue;
            };
            if next.as_ref().is_none_or(|(best, _)| seq < *best) {
                next = Some((seq, path));
            }
        }
        let Some((_seq, req_path)) = next else {
            return;
        };
        let Ok(bytes) = srx_sys::read_regular_file_capped(
            &req_path,
            MAX_CUJ1_APPROVAL_REQ_BYTES,
            "cuj1-approval-req",
        ) else {
            return;
        };
        let Ok(req) = serde_json::from_slice::<Cuj1ApprovalReqWire>(&bytes) else {
            return;
        };
        let matcher = srx_policy::LinearSecretMatcher::new();
        let (title, _) = matcher.redact(&format!("{}: {}", req.tool_name, req.command_preview));
        let (scope, _) = matcher.redact(&format!(
            "{}:{}:{}",
            req.action, req.resource_type, req.resource_id
        ));
        if let Ok(rec) = runtime.orch.approval_create_bound(
            Some(session_id),
            Some(turn_id),
            &title,
            &scope,
            None,
            Some(&req.action_risk),
        ) {
            emit_cuj1_approval_required(runtime, session_id, turn_id, &rec.id, &title);
            self.in_flight = Some((req.request_seq, rec.id));
        }
    }

    fn cleanup_pending(&mut self, runtime: &DaemonRuntime) {
        if let Some((seq, approval_id)) = self.in_flight.take() {
            let _ = runtime.orch.approval_decide(&srx_proto::ApprovalDecideReq {
                approval_id,
                allow: false,
                actor: "srxd-cuj1".to_owned(),
                note: Some("turn ended before approval".to_owned()),
                payload_blake3: None,
            });
            self.write_decision(seq, "deny");
        }
    }
}

fn publish_stream_deltas(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    stream_path: &Path,
    shown: &mut usize,
    started_at: Instant,
    first_token_ms: &mut Option<u64>,
) {
    if let Some(text) =
        srx_sys::read_regular_file_capped(stream_path, 4 * 1024 * 1024, "cuj1-stream")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        && text.len() > *shown
        && text.is_char_boundary(*shown)
    {
        let delta = &text[*shown..];
        *shown = text.len();
        if first_token_ms.is_none() {
            *first_token_ms = Some(started_at.elapsed().as_millis() as u64);
        }
        emit_cuj1_text_delta(runtime, session_id, turn_id, delta);
    }
}

#[derive(Debug, Deserialize)]
struct AgentRunJson {
    final_text: String,
    #[serde(default)]
    halted: bool,
    #[serde(default)]
    events: Vec<serde_json::Value>,
}

/// Returns the last halt reason from the agent run events, if the turn halted.
fn halt_reason_from_events(events: &[serde_json::Value]) -> Option<String> {
    events.iter().rev().find_map(|ev| {
        ev.get("Halted")
            .and_then(|halted| halted.get("reason"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    })
}

/// Reads the detail string of a `GoalHaltReason::TransportError` from its `Debug`
/// form `TransportError { detail: "<X>" }`. The detail begins with a fixed
/// `LlmError` phrase; any server text comes after it. Returns `None` for a halt
/// that is not a transport error.
fn transport_detail(reason: &str) -> Option<&str> {
    reason
        .strip_prefix("TransportError { detail: \"")
        .and_then(|rest| rest.strip_suffix("\" }"))
}

/// Reads the status code right after a fixed `marker` prefix. It keeps only the
/// leading digits, so a trailing server body never reaches the output.
fn status_after(detail: &str, marker: &str) -> Option<u16> {
    detail
        .strip_prefix(marker)
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse().ok())
}

/// Maps a model-transport halt reason to a short, safe operator message, or
/// `None` for a halt that is not a model-call failure (a turn cap, a stall, or a
/// cancel). It matches only the fixed `LlmError` phrase at the start of the
/// detail, never free server text, so a hostile body cannot force a wrong
/// reason. It adds only a fixed message and the status code; it never copies the
/// detail, which can hold a server body, an address, or a key.
fn model_failure_note(reason: &str) -> Option<String> {
    let detail = transport_detail(reason)?;
    if let Some(status) = status_after(detail, "permission denied with HTTP ") {
        return Some(format!(
            "The model refused the key (HTTP {status}). Check the model key, then retry."
        ));
    }
    if detail.starts_with("rate limited with retry delay ") {
        return Some("The rate limit is reached (HTTP 429). Wait a moment, then retry.".to_owned());
    }
    if detail == "billing cap reached" {
        return Some("The model billing cap is reached. Check the account, then retry.".to_owned());
    }
    let Some(inner) = detail.strip_prefix("transport failed: ") else {
        return Some("The model transport failed. Retry.".to_owned());
    };
    if let Some(status) = status_after(inner, "unexpected HTTP status ") {
        if (500..=599).contains(&status) {
            return Some(format!(
                "The model server failed (HTTP {status}). Retry later."
            ));
        }
        return Some(format!("The model request failed (HTTP {status})."));
    }
    if inner.starts_with("connect ") {
        if inner.contains("timed out") {
            return Some("The model did not answer in time. Retry later.".to_owned());
        }
        return Some(
            "Nothing answered at the model address. Check that the model server runs.".to_owned(),
        );
    }
    if inner.contains("timed out") {
        return Some("The model did not answer in time. Retry later.".to_owned());
    }
    if inner.starts_with("stream closed") || inner.starts_with("unexpected EOF") {
        return Some("The model answer stopped early. Retry.".to_owned());
    }
    Some("The model transport failed. Retry.".to_owned())
}

struct Cuj1State {
    in_flight: BTreeSet<String>,
    steers: BTreeMap<String, Vec<String>>,
}

fn state() -> &'static Mutex<Cuj1State> {
    static STATE: OnceLock<Mutex<Cuj1State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(Cuj1State {
            in_flight: BTreeSet::new(),
            steers: BTreeMap::new(),
        })
    })
}

fn cuj1_dir(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir.join("cuj1").join(session_id)
}

fn write_regular_atomic(path: &Path, bytes: &[u8], label: &str) -> Result<(), DaemonError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_dir =
        srx_sys::ensure_clean_dir(parent, label).map_err(|e| DaemonError::Io(e.to_string()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| DaemonError::Io(format!("invalid {label} filename")))?;
    srx_sys::OsFs::write_atomic_under(&srx_sys::NativeFs, &parent_dir, name, bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn read_utf8_capped(path: &Path, max_bytes: u64, label: &str) -> Result<String, DaemonError> {
    let raw = srx_sys::read_regular_file_capped(path, max_bytes, label)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    String::from_utf8(raw).map_err(|e| DaemonError::Io(e.to_string()))
}

fn write_flag(path: &Path, body: &str) -> Result<(), DaemonError> {
    write_regular_atomic(path, body.as_bytes(), "cuj1 flag")
}

fn parse_endpoint_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|port| *port != 0)
}

fn llm_endpoint_from_env() -> Option<(String, u16, String)> {
    let port = std::env::var("SRX_LLM_PORT")
        .ok()
        .and_then(|raw| parse_endpoint_port(&raw))?;
    let host = std::env::var("SRX_LLM_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    if host != "127.0.0.1" && host != "::1" && host != "localhost" {
        return None;
    }
    let protocol = std::env::var("SRX_LLM_PROTOCOL").unwrap_or_else(|_| "openai".to_owned());
    if protocol != "openai" && protocol != "anthropic" {
        return None;
    }
    Some((host, port, protocol))
}

fn llm_endpoint_from_state(state_dir: &Path) -> Option<(String, u16, String)> {
    let path = state_dir.join("llm-endpoint.toml");
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let body = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "llm endpoint").ok()?;
    let mut host = "127.0.0.1".to_owned();
    let mut port = None;
    let mut protocol = "openai".to_owned();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("host") {
            host = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("port") {
            port = parse_endpoint_port(rest.trim().trim_start_matches('=').trim());
        } else if let Some(rest) = trimmed.strip_prefix("protocol") {
            protocol = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_owned();
        }
    }
    if host != "127.0.0.1" && host != "::1" && host != "localhost" {
        return None;
    }
    Some((host, port?, protocol))
}

fn probe_loopback_engine() -> Option<(String, u16, String)> {
    for port in [11434_u16, 8080, 1234, 8000] {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            return Some(("127.0.0.1".to_owned(), port, "openai".to_owned()));
        }
    }
    None
}

fn llm_endpoint(state_dir: &Path, offline_mode: bool) -> Option<(String, u16, String)> {
    if let Some(endpoint) = llm_endpoint_from_env() {
        return Some(endpoint);
    }
    if let Some(endpoint) = llm_endpoint_from_state(state_dir) {
        return Some(endpoint);
    }
    if offline_mode {
        return probe_loopback_engine();
    }
    None
}

fn empty_laptop_guidance() -> String {
    "No live inference endpoint. For Cloud API, run `srx auth login` or export a provider API key. For Offline Local, run `srx models pull`.".to_owned()
}

fn env_flag_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn saved_mode_is_offline(state_dir: &Path) -> bool {
    let path = state_dir.join("onboarding-mode.toml");
    let Ok(body) = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "onboarding mode") else {
        return false;
    };
    body.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "mode = \"offline\"" || trimmed == "mode=\"offline\""
    })
}

fn user_config_egress_is_airgap(config_path: Option<&Path>) -> bool {
    const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;
    let resolved = config_path.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("srx").join("config.toml"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| p.join(".config").join("srx").join("config.toml"))
            })
    });
    let Some(path) = resolved else {
        return false;
    };
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    if meta.len() > MAX_USER_CONFIG_BYTES {
        return true;
    }
    let Ok(raw) = read_utf8_capped(&path, MAX_USER_CONFIG_BYTES, "user config.toml") else {
        return true;
    };
    match srx_kernel::read_network_egress_tier_from_toml(&raw) {
        Ok(Some(EgressTier::AirgapLocal)) | Err(_) => true,
        Ok(_) => false,
    }
}

enum CredentialSource {
    /// Resolved strictly inside `srx-proxy` via `OsKeychainBrokerResolver` (zero secret bytes in `srxd`).
    KeychainRef(String),
    /// Legacy local `state_dir/byok/<ENV>` file fallback.
    VaultSecret {
        slot: &'static str,
        secret: zeroize::Zeroizing<String>,
    },
}

struct VaultCredential {
    source: CredentialSource,
    upstream_host: &'static str,
    upstream_base: &'static str,
    protocol: &'static str,
}

impl VaultCredential {
    fn slot(&self) -> &str {
        match &self.source {
            CredentialSource::KeychainRef(uri) => uri.as_str(),
            CredentialSource::VaultSecret { slot, .. } => slot,
        }
    }
}

fn provider_route(
    env_key: &str,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    if keys.get(1).copied() == Some(env_key) {
        return Some((
            "keychain://sharbh/anthropic",
            "api.anthropic.com",
            "https://api.anthropic.com",
            "anthropic",
        ));
    }
    if keys.first().copied() == Some(env_key) {
        return Some((
            "keychain://sharbh/openai",
            "api.openai.com",
            "https://api.openai.com",
            "openai",
        ));
    }
    None
}

fn credential_from_secret(env_key: &str, secret: String) -> Option<VaultCredential> {
    let (slot, host, base, protocol) = provider_route(env_key)?;
    if secret.is_empty() || secret.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    Some(VaultCredential {
        source: CredentialSource::VaultSecret {
            slot,
            secret: zeroize::Zeroizing::new(secret),
        },
        upstream_host: host,
        upstream_base: base,
        protocol,
    })
}

fn read_vault_credential(state_dir: &Path) -> Option<VaultCredential> {
    let vault = state_dir.join("byok");
    let vault_meta = fs::symlink_metadata(&vault).ok()?;
    if vault_meta.file_type().is_symlink() || !vault_meta.is_dir() {
        return None;
    }
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    let ordered = [keys.get(1).copied(), keys.first().copied()];
    for env_key in ordered.into_iter().flatten() {
        if provider_route(env_key).is_none() {
            continue;
        }
        let path = vault.join(env_key);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o002) != 0 {
                continue;
            }
        }
        let Ok(secret) = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "vault credential")
        else {
            continue;
        };
        let secret = secret.trim().to_owned();
        if let Some(cred) = credential_from_secret(env_key, secret) {
            return Some(cred);
        }
    }
    None
}

fn provider_env_for_name(provider: &str) -> Option<&'static str> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    match provider {
        "openai" => keys.first().copied(),
        "anthropic" => keys.get(1).copied(),
        _ => None,
    }
}

fn keychain_credential_from_ref(env_key: &str, auth_kind: &str) -> Option<VaultCredential> {
    let (_default_slot, host, base, protocol) = provider_route(env_key)?;
    let (service, account) = srx_sandbox_sys::parse_os_keyring_ref(auth_kind)?;
    let is_safe_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.trim() == s
            && !s.chars().any(|c| {
                srx_proto::is_invisible_or_control(c)
                    || c.is_whitespace()
                    || matches!(c, '/' | '\\' | '?' | '#' | '@')
            })
    };
    if !is_safe_part(&service) || !is_safe_part(&account) {
        return None;
    }
    let canonical_uri = format!("keychain://{service}/{account}");
    Some(VaultCredential {
        source: CredentialSource::KeychainRef(canonical_uri),
        upstream_host: host,
        upstream_base: base,
        protocol,
    })
}

fn read_keyring_credential(runtime: &DaemonRuntime) -> Option<VaultCredential> {
    let rows = {
        let db = runtime.kernel_db.lock().ok()?;
        db.list_llm_account_refs().ok()?
    };
    for row in rows {
        let Some(env_key) = provider_env_for_name(&row.provider) else {
            continue;
        };
        if let Some(cred) = keychain_credential_from_ref(env_key, &row.auth_kind) {
            return Some(cred);
        }
    }
    None
}

fn read_cloud_credential(runtime: &DaemonRuntime) -> Option<VaultCredential> {
    read_vault_credential(&runtime.config.state_dir).or_else(|| read_keyring_credential(runtime))
}

struct CloudProxyGuard {
    child: Child,
    port: u16,
    upstream_host: String,
    protocol: String,
    receipt_seed_hex: String,
}

impl Drop for CloudProxyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_private_file(path: &Path, body: &str) -> Result<(), DaemonError> {
    write_flag(path, body)
}

fn spawn_cloud_proxy(
    state_dir: &Path,
    cred: &VaultCredential,
) -> Result<CloudProxyGuard, DaemonError> {
    let Some(proxy_bin) = locate_helper("srx-proxy") else {
        return Err(DaemonError::Io(
            "srx-proxy helper is missing. Build with `cargo build -p srx-sandbox --features proxy --bin srx-proxy`.".to_owned(),
        ));
    };
    let dir = state_dir.join("cuj1");
    srx_sys::ensure_clean_dir(&dir, "cuj1 state dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
    if seed == [0u8; 32] {
        seed[0] = 1;
    }
    let pubkey = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let mut session_bytes = [0u8; 16];
    getrandom::fill(&mut session_bytes)
        .map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
    if session_bytes == [0u8; 16] {
        session_bytes[0] = 1;
    }
    let cfg = ProxyConfig {
        session_id: SessionId(session_bytes),
        mode: ProxyMode::ScopedReverseProxy,
        egress_tier: EgressTier::InternetRelay,
        allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: cred.upstream_host.to_owned(),
            path_prefix: "/v1/".to_owned(),
            credential_slot: cred.slot().to_owned(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 0,
        }],
        deny_private_ranges: true,
        max_body_bytes: 1024 * 1024,
    };
    let cfg_path = dir.join("proxy-config.json");
    let cfg_json = serde_json::json!({
        "proxy": cfg,
        "upstream_base_url": cred.upstream_base,
        "byok_inference_only": true,
    })
    .to_string();
    write_private_file(&cfg_path, &cfg_json)?;
    let broker_payload = match &cred.source {
        CredentialSource::KeychainRef(_) => None,
        CredentialSource::VaultSecret { slot, secret } => Some(zeroize::Zeroizing::new(
            serde_json::json!({ *slot: secret.as_str() }).to_string(),
        )),
    };
    let mut cmd = Command::new(&proxy_bin);
    cmd.env_clear()
        .args([
            "--receipt-pubkey-hex",
            &hex_encode(&pubkey),
            "--config-json",
        ])
        .arg(&cfg_path)
        .args(srx_sys::parent_pid_args());
    if broker_payload.is_some() {
        cmd.arg("--broker-stdin-json").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    for key in ["PATH", "HOME", "TMPDIR", "LANG"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| DaemonError::Io(format!("spawn srx-proxy: {e}")))?;
    if let Some(broker) = broker_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(broker.as_bytes())
            .map_err(|e| DaemonError::Io(format!("write proxy broker FD: {e}")))?;
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DaemonError::Io("srx-proxy stdout missing".to_owned()))?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(result);
    });
    let line = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(line)) if !line.trim().is_empty() => line,
        Ok(Ok(_)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(
                "srx-proxy exited before listen_addr".to_owned(),
            ));
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(format!("read srx-proxy listen_addr: {e}")));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(
                "srx-proxy listen_addr timed out".to_owned(),
            ));
        }
    };
    let parsed: serde_json::Value = serde_json::from_str(line.trim())
        .map_err(|e| DaemonError::Io(format!("parse srx-proxy listen_addr: {e}")))?;
    let listen = parsed["listen_addr"]
        .as_str()
        .ok_or_else(|| DaemonError::Io("srx-proxy listen_addr missing".to_owned()))?;
    let port = listen
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| DaemonError::Io("srx-proxy listen_addr port invalid".to_owned()))?;
    Ok(CloudProxyGuard {
        child,
        port,
        upstream_host: cred.upstream_host.to_owned(),
        protocol: cred.protocol.to_owned(),
        receipt_seed_hex: hex_encode(&seed),
    })
}

fn locate_helper(name: &str) -> Option<PathBuf> {
    srx_sys::resolve_helper_bin(name)
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Slug prefix of the temporary worktree that isolates one chat turn.
const TURN_WORKTREE_PREFIX: &str = "cuj1-";
/// Number of hexadecimal nonce characters after [`TURN_WORKTREE_PREFIX`].
const TURN_WORKTREE_NONCE_LEN: usize = 12;

/// Returns `true` when `path` is a temporary chat-turn worktree directly under `worktrees_dir`.
fn is_turn_worktree(worktrees_dir: &Path, path: &Path) -> bool {
    path.parent() == Some(worktrees_dir)
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|slug| slug.strip_prefix(TURN_WORKTREE_PREFIX))
            .is_some_and(|nonce| {
                nonce.len() == TURN_WORKTREE_NONCE_LEN
                    && nonce.bytes().all(|b| b.is_ascii_hexdigit())
            })
}

/// Reaps dead worktree leases and unlinks leaked chat-turn worktrees.
///
/// Earlier versions also recorded leases for user worktrees. Those leases are released here, but
/// their directories stay, because they can hold uncommitted work.
pub fn reap_worktree_leases(runtime: &DaemonRuntime) {
    let now_ns = SystemClock.now_ns();
    let report = {
        let Ok(db) = runtime.kernel_db.lock() else {
            return;
        };
        db.reap_dead_worktree_leases(now_ns, |pid| {
            if pid == 0 {
                return None;
            }
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if alive { Some(1) } else { None }
        })
    };
    let Ok(report) = report else {
        return;
    };
    for path in report.reaped_paths {
        let p = PathBuf::from(&path);
        if is_turn_worktree(&runtime.orch.worktrees_dir, &p) && p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

/// Records a lease for a temporary chat-turn worktree, so that a later start can reap it.
///
/// Do not call this for a user worktree. A lease marks a directory that `srxd` can delete.
fn acquire_lease(runtime: &DaemonRuntime, worktree_path: &str) {
    let mut lease_id = [0u8; 16];
    lease_id.copy_from_slice(uuid::Uuid::now_v7().as_bytes());
    if lease_id == [0u8; 16] {
        lease_id[0] = 1;
    }
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.acquire_worktree_lease(lease_id, std::process::id(), 1, worktree_path, now_ns);
    }
}

impl DaemonRuntime {
    /// Returns `true` when `session_id` already has a live `CUJ 1` turn.
    pub fn cuj1_turn_in_flight(&self, session_id: &str) -> bool {
        state()
            .lock()
            .ok()
            .is_some_and(|g| g.in_flight.contains(session_id))
    }

    /// Records a mid-run steer and writes the steer file for `srx-agent`.
    pub fn cuj1_push_steer(&self, session_id: &str, text: &str) -> Result<(), DaemonError> {
        let bounded: String = text.chars().take(MAX_STEER_BYTES).collect();
        {
            let mut guard = state()
                .lock()
                .map_err(|_| DaemonError::Store("cuj1 state lock poisoned".to_owned()))?;
            guard
                .steers
                .entry(session_id.to_owned())
                .or_default()
                .push(bounded.clone());
        }
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        write_flag(&dir.join("steer.txt"), &bounded)?;
        Ok(())
    }

    /// Marks a session turn as cancelled so `srx-agent` and quick-check can stop.
    pub fn cuj1_request_cancel(&self, session_id: &str) -> Result<(), DaemonError> {
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        write_flag(&dir.join("cancel"), "1")?;
        write_flag(&dir.join("skip-verify"), "1")?;
        Ok(())
    }

    /// Runs the live `CUJ 1` turn: isolate, infer, stream `0x00CE` deltas, verify, restore, apply.
    pub fn cuj1_run_live_turn(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        {
            let mut guard = state()
                .lock()
                .map_err(|_| DaemonError::Store("cuj1 state lock poisoned".to_owned()))?;
            guard.in_flight.insert(session_id.to_owned());
        }
        let result = self
            .cuj1_run_live_turn_inner(session_id, prompt, model_id, agent_mode, history, turn_id);
        if let Ok(mut guard) = state().lock() {
            guard.in_flight.remove(session_id);
            guard.steers.remove(session_id);
        }
        result
    }

    fn cuj1_run_live_turn_inner(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        srx_sys::ensure_clean_dir(&dir, "cuj1 session dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("steer.txt"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("cancel"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("skip-verify"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("stream.txt"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("model-error"), "cuj1 control flag");
        write_flag(&dir.join("bucket"), "active")?;
        if let Err(reason) = self.cuj1_check_budget(session_id) {
            write_flag(&dir.join("bucket"), "blocked")?;
            return Ok(Cuj1TurnOutput {
                assistant_text: reason,
                streamed_live: false,
                ttft_ms: 0,
            });
        }

        let Some(agent_bin) = locate_helper("srx-agent") else {
            return Ok(Cuj1TurnOutput {
                assistant_text:
                    "srx-agent helper is missing. Rebuild the 21-crate CUJ 1 core and retry."
                        .to_owned(),
                streamed_live: false,
                ttft_ms: 0,
            });
        };
        let airgap = env_flag_truthy("SRX_AIRGAP");
        let offline_mode = saved_mode_is_offline(&self.config.state_dir)
            || airgap
            || user_config_egress_is_airgap(None);
        let mut cloud_proxy = None;
        let (host, port, protocol) = if let Some(endpoint) =
            llm_endpoint(&self.config.state_dir, offline_mode)
        {
            endpoint
        } else if !offline_mode {
            if let Some(cred) = read_cloud_credential(self) {
                match spawn_cloud_proxy(&self.config.state_dir, &cred) {
                    Ok(guard) => {
                        let endpoint = ("127.0.0.1".to_owned(), guard.port, guard.protocol.clone());
                        cloud_proxy = Some(guard);
                        endpoint
                    }
                    Err(err) => {
                        return Ok(Cuj1TurnOutput {
                            assistant_text: format!("Cloud API proxy failed to start: {err}"),
                            streamed_live: false,
                            ttft_ms: 0,
                        });
                    }
                }
            } else {
                return Ok(Cuj1TurnOutput {
                    assistant_text: empty_laptop_guidance(),
                    streamed_live: false,
                    ttft_ms: 0,
                });
            }
        } else {
            return Ok(Cuj1TurnOutput {
                assistant_text: empty_laptop_guidance(),
                streamed_live: false,
                ttft_ms: 0,
            });
        };

        let workspace = self.resolve_session_workspace(session_id);
        let same_primary =
            fs::canonicalize(&workspace).ok() == fs::canonicalize(&self.config.workspace_root).ok();
        let mut run_root = workspace.clone();
        let mut isolated = false;
        let mut _secondary_guard: Option<SecondaryWorktreeGuard> = None;
        if workspace.join(".git").exists() {
            let nonce = uuid::Uuid::now_v7().simple().to_string();
            let nonce = &nonce[..TURN_WORKTREE_NONCE_LEN.min(nonce.len())];
            let slug = format!("{TURN_WORKTREE_PREFIX}{nonce}");
            if same_primary {
                if self
                    .orch
                    .worktree_create(&WorktreeCreateReq {
                        slug: slug.clone(),
                        branch: Some(format!("task/{slug}")),
                        base_ref: Some("HEAD".to_owned()),
                        cow_seed: true,
                    })
                    .is_ok()
                {
                    let wt = self.orch.worktrees_dir.join(&slug);
                    acquire_lease(self, &wt.to_string_lossy());
                    if let Ok(rec) = self
                        .orch
                        .worktree_list()
                        .map(|rows| rows.into_iter().find(|row| row.slug == slug))
                        && let Some(rec) = rec
                    {
                        let _ = self.orch.set_worktree_owner(&rec.id, session_id);
                        bind_worktree_isolation(self, &rec.id);
                    }
                    run_root = wt;
                    isolated = true;
                }
            } else {
                let wt = self.orch.worktrees_dir.join(&slug);
                if let Ok(()) = fs::create_dir_all(&self.orch.worktrees_dir) {
                    let wt_str = wt.to_string_lossy().into_owned();
                    if git_output(
                        &workspace,
                        &["worktree", "add", "--detach", &wt_str, "HEAD"],
                    )
                    .is_some()
                    {
                        _secondary_guard = Some(SecondaryWorktreeGuard {
                            repo_root: workspace.clone(),
                            worktree_path: wt.clone(),
                        });
                        run_root = wt;
                        isolated = true;
                    }
                }
            }
        }

        let steer_path = dir.join("steer.txt");
        let cancel_path = dir.join("cancel");
        let stream_path = dir.join("stream.txt");
        let mut approval_bridge = Cuj1ApprovalBridge::new(dir.join("approvals"));
        approval_bridge.prepare_dir()?;
        let history_file = write_cuj1_history_file(&dir, history)?;
        let mut args = vec![
            "run".to_owned(),
            "--workspace".to_owned(),
            run_root.to_string_lossy().into_owned(),
            "--host".to_owned(),
            host,
            "--port".to_owned(),
            port.to_string(),
            "--model".to_owned(),
            model_id.to_owned(),
            "--prompt".to_owned(),
            prompt.to_owned(),
            "--mode".to_owned(),
            agent_mode.to_owned(),
            "--protocol".to_owned(),
            protocol,
            "--json".to_owned(),
            "--steer-file".to_owned(),
            steer_path.to_string_lossy().into_owned(),
            "--cancel-file".to_owned(),
            cancel_path.to_string_lossy().into_owned(),
            "--stream-file".to_owned(),
            stream_path.to_string_lossy().into_owned(),
            "--approval-dir".to_owned(),
            approval_bridge.dir().to_string_lossy().into_owned(),
        ];
        if let Some(hp) = history_file.as_ref() {
            args.push("--history-file".to_owned());
            args.push(hp.to_string_lossy().into_owned());
        }
        if isolated {
            // The worktree is disposable and the Restore Point covers the workspace.
            args.push("--ephemeral-checkpoints".to_owned());
        } else {
            args.push("--state-dir".to_owned());
            args.push(self.config.state_dir.to_string_lossy().into_owned());
        }
        let mut stdin_bytes = None;
        if let Some(proxy) = cloud_proxy.as_ref() {
            args.push("--upstream-host".to_owned());
            args.push(proxy.upstream_host.clone());
            args.push("--receipt-stdin".to_owned());
            stdin_bytes = Some(proxy.receipt_seed_hex.as_bytes().to_vec());
        }
        let mut extra_env = worktree_spawn_env(self, &run_root);
        if !isolated {
            extra_env.extend(crate::KEYRING_ENV.iter().filter_map(|key| {
                let value = std::env::var(key).ok()?;
                Some(((*key).to_owned(), value))
            }));
        }
        let started_at = Instant::now();
        let done = AtomicBool::new(false);
        let mut shown = 0usize;
        let mut first_token_ms: Option<u64> = None;
        let run_result = std::thread::scope(|scope| {
            let tail_done = &done;
            let tail_stream_path = &stream_path;
            let tail_shown = &mut shown;
            let tail_first = &mut first_token_ms;
            let tail_approval = &mut approval_bridge;
            let tailer = scope.spawn(move || {
                while !tail_done.load(Ordering::Relaxed) {
                    publish_stream_deltas(
                        self,
                        session_id,
                        turn_id,
                        tail_stream_path,
                        tail_shown,
                        started_at,
                        tail_first,
                    );
                    tail_approval.poll(self, session_id, turn_id);
                    std::thread::sleep(CUJ1_STREAM_POLL_INTERVAL);
                }
            });
            let out = crate::run_worker_json_with_env(
                &agent_bin,
                &args,
                stdin_bytes.as_deref(),
                AGENT_TIMEOUT,
                &extra_env,
            );
            done.store(true, Ordering::Relaxed);
            let _ = tailer.join();
            out
        });
        approval_bridge.cleanup_pending(self);
        publish_stream_deltas(
            self,
            session_id,
            turn_id,
            &stream_path,
            &mut shown,
            started_at,
            &mut first_token_ms,
        );
        let stdout = match run_result {
            Ok(bytes) => bytes,
            Err(err) => {
                write_flag(&dir.join("bucket"), "failed")?;
                return Ok(Cuj1TurnOutput {
                    assistant_text: format!("Live agent turn failed: {err}"),
                    streamed_live: shown > 0,
                    ttft_ms: first_token_ms.unwrap_or(0),
                });
            }
        };
        drop(cloud_proxy);
        let parsed: AgentRunJson = serde_json::from_slice(&stdout).unwrap_or(AgentRunJson {
            final_text: String::from_utf8_lossy(&stdout).into_owned(),
            halted: false,
            events: Vec::new(),
        });
        // A model-call failure during the goal loop ends the run as a halt with a
        // transport reason. The note is a short, safe message; it never carries
        // the raw detail, which can hold a server body, an address, or a key.
        let model_note = if parsed.halted {
            halt_reason_from_events(&parsed.events).and_then(|reason| model_failure_note(&reason))
        } else {
            None
        };
        let mut assistant = parsed.final_text;
        if assistant.trim().is_empty() && model_note.is_none() {
            assistant = "The agent turn finished with empty text.".to_owned();
        }
        let streamed_live = shown > 0;
        let ttft_ms = first_token_ms.unwrap_or(0);
        // Name the files the agent wrote with its file tools that git ignores.
        // `git add -A` skips them, so the patch never carries them. A build output
        // a command made is never named, only a file-tool write. This runs even
        // when the staged diff is empty, so an ignored-only turn still tells the
        // user what did not reach them. It stays in its own `isolated` block right
        // after the token count, so it does not collide with a change to the main
        // block below or with a note inserted just before it.
        if isolated {
            let agent_paths = agent_written_paths(&stdout, &run_root);
            if let Some(note) = undelivered_files_note(&run_root, &agent_paths) {
                assistant.push_str(&note);
                if streamed_live {
                    emit_cuj1_text_delta(self, session_id, turn_id, &note);
                }
            }
        }

        // Tell the user the model failed, next to any apply or verify note, so
        // both facts reach every surface. The note goes in before the apply path
        // so it reaches the user on each exit, while the verify, apply, and
        // bucket logic below stays exactly as on a healthy turn. A separate
        // `model-error` flag, not the bucket, gives the CLI its exit code, so an
        // applied edit still reads as `ready` on every session view.
        if let Some(note) = model_note.as_deref() {
            let piece = if assistant.is_empty() {
                note.to_owned()
            } else {
                format!("\n{note}")
            };
            assistant.push_str(&piece);
            if streamed_live {
                emit_cuj1_text_delta(self, session_id, turn_id, &piece);
            }
            let _ = write_flag(&dir.join("model-error"), "transport");
        }

        if isolated {
            let _ = git_output(&run_root, &["add", "-A"]);
            let diff = git_output(&run_root, &["diff", "--cached", "--"]).unwrap_or_default();
            if !diff.trim().is_empty() {
                if is_read_only_agent_mode(agent_mode) {
                    let note = "\nRead-only mode active. Patch apply skipped.";
                    assistant.push_str(note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, note);
                    }
                    let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
                    write_flag(&dir.join("bucket"), "ready")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                    });
                }
                if let Err(reason) = deny_protected_diff(&diff) {
                    let note = format!("\nProtected-path write denied. Apply skipped. {reason}");
                    assistant.push_str(&note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, &note);
                    }
                    write_flag(&dir.join("bucket"), "blocked")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                    });
                }
                let skip = dir.join("skip-verify").is_file();
                if !skip {
                    match self.cuj1_verify_worktree(&run_root, &diff, &dir, &workspace) {
                        Ok(note) => {
                            let suffix = format!("\n{note}");
                            assistant.push_str(&suffix);
                            if streamed_live {
                                emit_cuj1_text_delta(self, session_id, turn_id, &suffix);
                            }
                        }
                        Err(reason) => {
                            let note = format!("\nQuick Check failed. Apply skipped. {reason}");
                            assistant.push_str(&note);
                            if streamed_live {
                                emit_cuj1_text_delta(self, session_id, turn_id, &note);
                            }
                            write_flag(&dir.join("bucket"), "failed")?;
                            return Ok(Cuj1TurnOutput {
                                assistant_text: assistant,
                                streamed_live,
                                ttft_ms,
                            });
                        }
                    }
                } else {
                    let note = "\nQuick Check skipped.";
                    assistant.push_str(note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, note);
                    }
                }
                self.cuj1_save_restore_point(session_id, &workspace, &diff)?;
                let apply_note = if let Err(reason) = apply_diff(&workspace, &diff) {
                    apply_failed_note(
                        &reason,
                        restore_point_diff_path(&self.config.state_dir, session_id).as_deref(),
                        &patch_add_targets(&run_root, &workspace),
                    )
                } else {
                    // Record the post-turn state so an undo can tell this output
                    // apart from a later user edit. A failed record must not fail
                    // the turn, so an undo later falls back to the pre-image check.
                    let _ = record_post_state(&self.config.state_dir, &workspace, session_id);
                    "\nRestore Point saved. Patch applied.".to_owned()
                };
                assistant.push_str(&apply_note);
                if streamed_live {
                    emit_cuj1_text_delta(self, session_id, turn_id, &apply_note);
                }
            }
        }
        let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
        write_flag(&dir.join("bucket"), "ready")?;
        Ok(Cuj1TurnOutput {
            assistant_text: assistant,
            streamed_live,
            ttft_ms,
        })
    }

    fn cuj1_check_budget(&self, session_id: &str) -> Result<(), String> {
        let Some(uuid) = parse_session_uuid(session_id) else {
            return Ok(());
        };
        let db = self
            .audit_db
            .lock()
            .map_err(|_| "audit lock poisoned".to_owned())?;
        db.check_dispatch_allowed(CampaignId(uuid), TaskId(uuid))
            .map_err(|_| "Task budget cap is open. The agent cannot raise the cap.".to_owned())
    }

    fn cuj1_record_spend(&self, session_id: &str, assistant_bytes: u64) -> Result<(), String> {
        let Some(uuid) = parse_session_uuid(session_id) else {
            return Ok(());
        };
        let cost = MicroUsd(assistant_bytes.saturating_mul(2).max(1));
        let db = self
            .audit_db
            .lock()
            .map_err(|_| "audit lock poisoned".to_owned())?;
        db.record_spend(CampaignId(uuid), TaskId(uuid), cost, SystemClock.now_ns())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn cuj1_verify_worktree(
        &self,
        worktree: &Path,
        diff: &str,
        dir: &Path,
        detect_root: &Path,
    ) -> Result<String, String> {
        let diff_path = dir.join("patch.diff");
        write_regular_atomic(&diff_path, diff.as_bytes(), "cuj1 patch diff")
            .map_err(|e| e.to_string())?;
        let Some(verify_bin) = locate_helper("srx-verify") else {
            return Err("srx-verify helper is missing".to_owned());
        };
        let skip_path = dir.join("skip-verify");
        // Detect the applicable check from the pre-turn workspace, run it against
        // the edited worktree. This keeps a manifest deletion in this turn from
        // turning a refusal into an apply.
        let args = vec![
            "quick-check".to_owned(),
            "--workspace".to_owned(),
            worktree.to_string_lossy().into_owned(),
            "--detect-root".to_owned(),
            detect_root.to_string_lossy().into_owned(),
            "--diff".to_owned(),
            diff_path.to_string_lossy().into_owned(),
            "--skip-file".to_owned(),
            skip_path.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ];
        let extra_env = worktree_spawn_env(self, worktree);
        match run_verify_with_skip(&verify_bin, &args, VERIFY_TIMEOUT, &extra_env, &skip_path) {
            Ok(VerifyWait::Skipped) => Ok("Quick Check skipped.".to_owned()),
            Ok(VerifyWait::Passed(bytes)) => {
                let text = String::from_utf8_lossy(&bytes);
                if text.contains("\"skipped\":true") || text.contains("\"skipped\": true") {
                    if text.contains("no-quick-check-detected") {
                        return Ok(
                            "No quick check is known for this project. Applying without a check."
                                .to_owned(),
                        );
                    }
                    return Ok("Quick Check skipped.".to_owned());
                }
                let _ = write_verify_receipt(
                    &self.config.state_dir,
                    worktree,
                    diff,
                    "srx-verify quick-check",
                    0,
                );
                Ok(format!("Quick Check passed. {text}"))
            }
            Err(err) => {
                if skip_path.is_file() {
                    return Ok("Quick Check skipped.".to_owned());
                }
                let _ = write_verify_receipt(
                    &self.config.state_dir,
                    worktree,
                    diff,
                    "srx-verify quick-check",
                    1,
                );
                Err(err)
            }
        }
    }

    fn resolve_session_workspace(&self, session_id: &str) -> PathBuf {
        if let Some(uuid) = parse_session_uuid(session_id)
            && let Ok(db) = self.kernel_db.lock()
            && let Ok(Some(row)) = db.get_chat_session(*uuid.as_bytes())
            && let Some(valid) = validate_session_workspace_dir(&row.repo_id)
        {
            return valid;
        }
        self.config.workspace_root.clone()
    }

    pub fn cuj1_save_restore_point(
        &self,
        session_id: &str,
        workspace: &Path,
        diff: &str,
    ) -> Result<(), DaemonError> {
        let head =
            git_output(workspace, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
        let now_ns = SystemClock.now_ns();
        let rel_paths = diff_paths(diff);
        crate::restore::save_encrypted_restore_point(
            &self.config.state_dir,
            workspace,
            session_id,
            head.trim(),
            now_ns,
            &rel_paths,
            diff,
            self.restore_keys.as_ref(),
        )
    }

    /// Lists the Restore Points of `session_id` that an undo must restore, newest first.
    ///
    /// `since_ns` is the time of the first chat node that the undo removes. A turn saves its
    /// Restore Point after that time, so a turn without edits selects nothing. `None` selects
    /// the newest Restore Point, for a session without chat nodes.
    pub(crate) fn cuj1_restore_points_since(
        &self,
        session_id: &str,
        since_ns: Option<i64>,
    ) -> Vec<String> {
        let mut stems =
            active_restore_stems(&self.config.state_dir.join("restore-points"), session_id);
        match since_ns.map(|ns| u128::try_from(ns).unwrap_or(0)) {
            Some(since) => stems.retain(|(created, _)| *created >= since),
            None => stems.truncate(1),
        }
        stems.into_iter().map(|(_, stem)| stem).collect()
    }

    /// Restores workspace files from the Restore Points in `stems`, newest first. Each restored
    /// point is marked, so a later undo does not select it again.
    pub(crate) fn cuj1_undo_restore_points(
        &self,
        session_id: &str,
        stems: &[String],
    ) -> Result<(), DaemonError> {
        let workspace = self.resolve_session_workspace(session_id);
        for stem in stems {
            undo_restore_point(
                &self.config.state_dir,
                &workspace,
                stem,
                self.restore_keys.as_ref(),
            )?;
        }
        Ok(())
    }

    /// Re-applies the patches that an undo of `stems` (newest first) reverted.
    pub(crate) fn cuj1_redo_restore_points(
        &self,
        session_id: &str,
        stems: &[String],
    ) -> Result<(), DaemonError> {
        let workspace = self.resolve_session_workspace(session_id);
        for stem in stems.iter().rev() {
            redo_restore_point(&self.config.state_dir, &workspace, stem)?;
        }
        Ok(())
    }

    /// Lists the files an undo of `stems` (newest first) would overwrite or delete. An empty
    /// list means an undo keeps the workspace byte-exact.
    pub(crate) fn cuj1_undo_changed_files(
        &self,
        session_id: &str,
        stems: &[String],
    ) -> Result<Vec<String>, DaemonError> {
        let workspace = self.resolve_session_workspace(session_id);
        undo_changed_files(
            &self.config.state_dir,
            &workspace,
            stems,
            self.restore_keys.as_ref(),
        )
    }
}

fn diff_paths(diff: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in diff.lines() {
        let Some(rest) = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("--- a/"))
        else {
            continue;
        };
        let rel = rest.trim();
        if rel.is_empty()
            || rel == "/dev/null"
            || rel.contains("..")
            || rel.starts_with('/')
            || rel
                .chars()
                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        {
            continue;
        }
        if !out.iter().any(|seen| seen == rel) {
            out.push(rel.to_owned());
        }
    }
    out
}

fn remove_created_restore_paths(workspace: &Path, manifest_path: &Path) -> Result<(), DaemonError> {
    let Ok(raw) = read_utf8_capped(manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest")
    else {
        return Ok(());
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(());
    };
    let Some(created) = parsed.get("created_paths").and_then(|v| v.as_array()) else {
        return Ok(());
    };
    for item in created {
        let Some(rel) = item.as_str() else {
            continue;
        };
        if rel.is_empty()
            || rel == "/dev/null"
            || rel.contains("..")
            || rel.starts_with('/')
            || rel
                .chars()
                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        {
            return Err(DaemonError::BadRequest(
                "restore created_paths entry is invalid".to_owned(),
            ));
        }
        srx_sys::remove_regular_file_nofollow(&workspace.join(rel), "undo created file")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Suffix of the marker file for a Restore Point that an undo already restored.
const UNDONE_SUFFIX: &str = ".undone";

/// Lists the Restore Points of `session_id` that no undo has restored, newest first.
fn active_restore_stems(dir: &Path, session_id: &str) -> Vec<(u128, String)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let prefix = format!("{session_id}-");
    let mut stems = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(ns) = rest.strip_suffix(".json") else {
            continue;
        };
        let Ok(created) = ns.parse::<u128>() else {
            continue;
        };
        let stem = format!("{session_id}-{ns}");
        if fs::symlink_metadata(dir.join(format!("{stem}{UNDONE_SUFFIX}"))).is_err() {
            stems.push((created, stem));
        }
    }
    stems.sort_unstable_by(|a, b| b.cmp(a));
    stems
}

fn latest_restore_stem(dir: &Path, session_id: &str) -> Option<String> {
    active_restore_stems(dir, session_id)
        .into_iter()
        .next()
        .map(|(_, stem)| stem)
}

fn undo_restore_point(
    state_dir: &Path,
    workspace: &Path,
    stem: &str,
    keys: &dyn srx_store::CheckpointKeyStore,
) -> Result<(), DaemonError> {
    let dir = state_dir.join("restore-points");
    let manifest_path = dir.join(format!("{stem}.json"));
    let raw = read_utf8_capped(&manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest")?;
    let manifest: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
        DaemonError::BadRequest(format!("Undo refused. Restore Point manifest invalid: {e}"))
    })?;
    if manifest.get("schema").and_then(serde_json::Value::as_str)
        != Some(crate::restore::RESTORE_POINT_SCHEMA_V2)
    {
        return Err(DaemonError::BadRequest(
            crate::restore::LEGACY_PLAINTEXT_HINT.to_owned(),
        ));
    }
    crate::restore::restore_encrypted_pre_images(state_dir, workspace, stem, &manifest, keys)?;
    remove_created_restore_paths(workspace, &manifest_path)?;
    write_flag(&dir.join(format!("{stem}{UNDONE_SUFFIX}")), "undone")
}

fn redo_restore_point(state_dir: &Path, workspace: &Path, stem: &str) -> Result<(), DaemonError> {
    let dir = state_dir.join("restore-points");
    let diff_path = dir.join(format!("{stem}.diff"));
    let diff = read_utf8_capped(&diff_path, MAX_CUJ1_ARTIFACT_BYTES, "restore diff")?;
    apply_diff(workspace, &diff).map_err(DaemonError::Io)?;
    srx_sys::remove_regular_file_nofollow(
        &dir.join(format!("{stem}{UNDONE_SUFFIX}")),
        "restore undo marker",
    )
    .map_err(|e| DaemonError::Io(e.to_string()))
}

/// Describes a live workspace file for the undo safety check.
enum FileState {
    /// The file does not exist. Only a true `NotFound` reaches this state.
    Absent,
    /// A readable regular file, with its streamed `blake3` hex digest.
    Hash(String),
    /// A symlink, a directory, or otherwise not a readable regular file. An undo
    /// must never treat this as a match.
    Unreadable,
}

/// Returns the live state of `path`. It follows no symlink and streams the digest,
/// so a file larger than the artifact cap still hashes. Only a true `NotFound`
/// counts as absent. Every other failure counts as unreadable and blocks an undo.
fn file_state(path: &Path) -> FileState {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileState::Absent,
        Err(_) => FileState::Unreadable,
        Ok(meta) if meta.file_type().is_file() => match hash_regular_file(path) {
            Some(hex) => FileState::Hash(hex),
            None => FileState::Unreadable,
        },
        Ok(_) => FileState::Unreadable,
    }
}

/// Streams the `blake3` digest of a regular file with no symlink follow.
fn hash_regular_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = srx_sys::open_regular_read_nofollow(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

/// Rejects a relative path that would escape the workspace or hide control bytes.
fn is_unsafe_rel(rel: &str) -> bool {
    rel.is_empty()
        || rel == "/dev/null"
        || rel.contains("..")
        || rel.starts_with('/')
        || rel
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
}

/// Reads target relative paths from a Restore Point manifest (`pre_blobs` or
/// `pre_cas`, plus `created_paths`). Drops unsafe entries.
fn restore_target_paths(manifest_path: &Path) -> Option<Vec<String>> {
    let raw = read_utf8_capped(manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest").ok()?;
    let parsed = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let mut out = Vec::new();
    let pre_obj = parsed
        .get("pre_blobs")
        .or_else(|| parsed.get("pre_cas"))
        .and_then(|v| v.as_object())?;
    for rel in pre_obj.keys() {
        if !is_unsafe_rel(rel) && !out.iter().any(|seen| seen == rel) {
            out.push(rel.clone());
        }
    }
    if let Some(items) = parsed.get("created_paths").and_then(|v| v.as_array()) {
        for rel in items.iter().filter_map(|v| v.as_str()) {
            if !is_unsafe_rel(rel) && !out.iter().any(|seen| seen == rel) {
                out.push(rel.to_owned());
            }
        }
    }
    Some(out)
}

/// Records the on-disk state of each restore target for the latest Restore Point
/// of `session_id`, right after the agent turn applied its patch. An undo reads
/// this record to tell the turn output apart from a later user edit. A deleted
/// target stores `absent`. Every other target stores its `blake3` digest.
fn record_post_state(
    state_dir: &Path,
    workspace: &Path,
    session_id: &str,
) -> Result<(), DaemonError> {
    let dir = state_dir.join("restore-points");
    let Some(stem) = latest_restore_stem(&dir, session_id) else {
        return Ok(());
    };
    let Some(targets) = restore_target_paths(&dir.join(format!("{stem}.json"))) else {
        return Ok(());
    };
    let mut map = serde_json::Map::new();
    for rel in &targets {
        match file_state(&workspace.join(rel)) {
            FileState::Absent => {
                map.insert(rel.clone(), serde_json::Value::String("absent".to_owned()));
            }
            FileState::Hash(hex) => {
                map.insert(rel.clone(), serde_json::Value::String(hex));
            }
            // Leave an unreadable target out, so an undo falls back to the
            // pre-image comparison and fails closed.
            FileState::Unreadable => {}
        }
    }
    write_flag(
        &dir.join(format!("{stem}.post")),
        &serde_json::Value::Object(map).to_string(),
    )
}

/// Reads the post-turn state record written by `record_post_state`. A missing or
/// unreadable record yields an empty map, so an undo falls back to the pre-image
/// comparison and fails closed.
fn read_post_state(post_path: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(raw) = read_utf8_capped(post_path, MAX_CUJ1_ARTIFACT_BYTES, "restore post state") else {
        return out;
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    for (rel, value) in map {
        if let Some(s) = value.as_str() {
            out.insert(rel, s.to_owned());
        }
    }
    out
}

/// Lists the restore targets whose live content no longer matches the agent turn
/// output for the Restore Points in `stems`, newest first. An empty list means an
/// undo is safe: each target still holds the turn output, or it already holds the
/// pre-turn image that an undo would write. A non-empty list means an undo would
/// overwrite or delete a later user edit.
fn undo_changed_files(
    state_dir: &Path,
    workspace: &Path,
    stems: &[String],
    keys: &dyn srx_store::CheckpointKeyStore,
) -> Result<Vec<String>, DaemonError> {
    let dir = state_dir.join("restore-points");
    // The state that the undo of a newer Restore Point leaves behind: the digest of the
    // file, or `None` for an absent file. The next older point must see this state.
    let mut restored: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut changed = Vec::new();
    for stem in stems {
        collect_changed_targets(
            state_dir,
            workspace,
            &dir,
            stem,
            keys,
            &mut restored,
            &mut changed,
        )?;
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}

fn collect_changed_targets(
    state_dir: &Path,
    workspace: &Path,
    dir: &Path,
    stem: &str,
    keys: &dyn srx_store::CheckpointKeyStore,
    restored: &mut BTreeMap<String, Option<String>>,
    changed: &mut Vec<String>,
) -> Result<(), DaemonError> {
    let manifest_path = dir.join(format!("{stem}.json"));
    let Ok(raw) = read_utf8_capped(&manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest")
    else {
        return Err(DaemonError::BadRequest(
            "Undo refused. The Restore Point record is not readable.".to_owned(),
        ));
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Err(DaemonError::BadRequest(
            "Undo refused. The Restore Point record is not readable.".to_owned(),
        ));
    };
    let (pre, created) =
        crate::restore::load_encrypted_pre_digests(state_dir, stem, &manifest, keys)?;
    let post = read_post_state(&dir.join(format!("{stem}.post")));
    // The undo targets are the files it writes: modified or deleted files from the
    // pre-image store, and agent-created files that an undo deletes.
    let mut targets: Vec<String> = pre.keys().cloned().collect();
    for rel in &created {
        if !targets.iter().any(|seen| seen == rel) {
            targets.push(rel.clone());
        }
    }
    for rel in &targets {
        let live = match restored.get(rel) {
            Some(Some(hex)) => FileState::Hash(hex.clone()),
            Some(None) => FileState::Absent,
            None => file_state(&workspace.join(rel)),
        };
        restored.insert(rel.clone(), pre.get(rel).cloned());
        // Safe when the live file matches the pre-turn image an undo would write.
        // A created target has no pre image, so an undo deletes it and an absent
        // live file matches.
        let at_pre = match (&live, pre.get(rel)) {
            (FileState::Absent, None) => true,
            (FileState::Hash(live_hex), Some(pre_hex)) => live_hex == pre_hex,
            _ => false,
        };
        // Safe when the live file still matches the recorded agent turn output.
        let at_post = match (&live, post.get(rel)) {
            (FileState::Absent, Some(rec)) => rec == "absent",
            (FileState::Hash(live_hex), Some(rec)) => live_hex == rec,
            _ => false,
        };
        if !at_pre && !at_post {
            changed.push(rel.clone());
        }
    }
    Ok(())
}

fn apply_diff(workspace: &Path, diff: &str) -> Result<(), String> {
    deny_protected_diff(diff)?;
    let mut child = Command::new("git")
        .args(["apply", "--whitespace=nowarn", "-"])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(diff.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// Most undelivered files named in a turn note before a trailing count.
const MAX_UNDELIVERED_SHOWN: usize = 10;

/// Most patch files named in the apply-failure recovery before it falls back to
/// `git add -u`.
const MAX_RECOVERY_ADD: usize = 10;

/// Lists the workspace paths the agent wrote with its file tools during the
/// run. It reads the `events` the agent reported and keeps a path only when the
/// same call id has a `ToolCompleted` with `ok=true` and no `ToolDenied`, so a
/// write that was refused or failed is never named. It keeps only `write_file`,
/// `edit_file`, and `apply_patch` paths, including each hunk path of a multi-file
/// patch, so a file a command produced, such as a build output, never appears.
/// Each kept path is made relative to `run_root` and must exist there now, so a
/// file written and then deleted, an absolute path outside the worktree, or a
/// path that escapes it is dropped without hiding the others.
fn agent_written_paths(stdout: &[u8], run_root: &Path) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(stdout) else {
        return Vec::new();
    };
    let Some(events) = value.get("events").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut completed_ok: BTreeSet<String> = BTreeSet::new();
    let mut denied: BTreeSet<String> = BTreeSet::new();
    let mut requested: Vec<(String, Vec<String>)> = Vec::new();
    for ev in events {
        if let Some(done) = ev.get("ToolCompleted") {
            if done.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
                && let Some(id) = done.get("id").and_then(serde_json::Value::as_str)
            {
                completed_ok.insert(id.to_owned());
            }
            continue;
        }
        if let Some(deny) = ev.get("ToolDenied") {
            if let Some(id) = deny.get("id").and_then(serde_json::Value::as_str) {
                denied.insert(id.to_owned());
            }
            continue;
        }
        let Some(call) = ev.get("ToolRequested").and_then(|t| t.get("call")) else {
            continue;
        };
        let name = call
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !matches!(name, "write_file" | "edit_file" | "apply_patch") {
            continue;
        }
        let Some(id) = call.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(args) = call.get("arguments") else {
            continue;
        };
        let mut paths = Vec::new();
        if let Some(path) = args.get("path").and_then(serde_json::Value::as_str) {
            paths.push(path.to_owned());
        }
        if let Some(hunks) = args.get("hunks").and_then(serde_json::Value::as_array) {
            for hunk in hunks {
                if let Some(path) = hunk.get("path").and_then(serde_json::Value::as_str) {
                    paths.push(path.to_owned());
                }
            }
        }
        if !paths.is_empty() {
            requested.push((id.to_owned(), paths));
        }
    }
    let Ok(root_canon) = run_root.canonicalize() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (id, paths) in &requested {
        if !completed_ok.contains(id) || denied.contains(id) {
            continue;
        }
        for path in paths {
            if let Some(rel) = resolve_in_run_root(&root_canon, path)
                && !out.iter().any(|seen| seen == &rel)
            {
                out.push(rel);
            }
        }
    }
    out
}

/// Resolves `path` to a path relative to `run_root` that exists under it now.
/// `root_canon` is the canonical `run_root`. It returns `None` for a path that
/// does not exist, or one that resolves outside `run_root`, such as an absolute
/// path elsewhere or one that escapes with `..`. It accepts an absolute path only
/// when it is inside `run_root`, returned relative.
fn resolve_in_run_root(root_canon: &Path, path: &str) -> Option<String> {
    let candidate = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        root_canon.join(path)
    };
    let canon = candidate.canonicalize().ok()?;
    let rel = canon.strip_prefix(root_canon).ok()?;
    rel.to_str().map(ToOwned::to_owned)
}

/// Returns the subset of `paths` that git ignores in `run_root`. It asks git,
/// which folds no directory and names each real path. It never fails the turn: an
/// unreadable result yields an empty list, so the note stays silent rather than
/// guess.
fn git_check_ignore(run_root: &Path, paths: &[String]) -> Vec<String> {
    // `check-ignore -z` only reads paths from stdin, so feed them NUL-ended and
    // read the matched subset NUL-ended. This keeps any path byte intact.
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path.as_bytes());
        input.push(0);
    }
    let child = Command::new("git")
        .args(["check-ignore", "--stdin", "-z"])
        .current_dir(run_root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return Vec::new();
    };
    // Write stdin on a separate thread while the main thread drains stdout with
    // `wait_with_output`, so a long path list cannot deadlock with the daemon
    // still writing while git blocks on a full stdout pipe. Dropping the handle
    // in the thread closes stdin, so git sees the end of the input.
    let stdin = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(&input);
        }
    });
    let out = child.wait_with_output();
    let _ = writer.join();
    let Ok(out) = out else {
        return Vec::new();
    };
    // `check-ignore` exits 1 when nothing matches; that is not an error.
    if !out.status.success() && out.status.code() != Some(1) {
        return Vec::new();
    }
    out.stdout
        .split(|byte| *byte == 0)
        .filter_map(|p| std::str::from_utf8(p).ok())
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Builds the note that names the agent's file-tool writes that git ignores, so
/// `git add -A` skipped them and the patch did not carry them. It shows at most
/// [`MAX_UNDELIVERED_SHOWN`] names and then a count. It returns `None` when the
/// turn delivered every file the agent wrote.
fn undelivered_files_note(run_root: &Path, agent_paths: &[String]) -> Option<String> {
    if agent_paths.is_empty() {
        return None;
    }
    let ignored = git_check_ignore(run_root, agent_paths);
    if ignored.is_empty() {
        return None;
    }
    let total = ignored.len();
    let shown = ignored
        .iter()
        .take(MAX_UNDELIVERED_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let hidden = total.saturating_sub(MAX_UNDELIVERED_SHOWN);
    let more = if hidden > 0 {
        format!(", and {hidden} more")
    } else {
        String::new()
    };
    Some(format!(
        "\nYour .gitignore excludes {total} file(s) the agent wrote, so the turn did not apply them: {shown}{more}."
    ))
}

/// Lists the patch's target paths that also exist in the user's tree, so the
/// recovery note stages only those files. It reads the staged names with `-z`,
/// so no path is quoted, and keeps a path only when `workspace` holds it. An
/// untracked file the user did not stage, such as a secret, is never named.
fn patch_add_targets(run_root: &Path, workspace: &Path) -> Vec<String> {
    let out = Command::new("git")
        .args(["diff", "--cached", "--name-only", "-z"])
        .current_dir(run_root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output();
    let Ok(out) = out else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    out.stdout
        .split(|byte| *byte == 0)
        .filter_map(|p| std::str::from_utf8(p).ok())
        .filter(|p| !p.is_empty())
        .filter(|p| workspace.join(p).exists())
        .map(str::to_owned)
        .collect()
}

/// Returns the saved patch path for the latest Restore Point of `session_id`.
fn restore_point_diff_path(state_dir: &Path, session_id: &str) -> Option<PathBuf> {
    let dir = state_dir.join("restore-points");
    latest_restore_stem(&dir, session_id).map(|stem| dir.join(format!("{stem}.diff")))
}

/// Single-quotes a path for a copy-ready shell command, so a space or a quote in
/// the path does not break the command.
fn shell_quote(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 2);
    out.push('\'');
    for ch in path.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds the apply-failure note. It names the saved patch and a tested recovery
/// that keeps the user's own edits. The recovery stages the current work first,
/// so `git apply --3way` has an index to merge against; without that stage the
/// command stops with "does not match index" and changes nothing. A conflict
/// writes markers and keeps the user's text.
fn apply_failed_note(reason: &str, patch_path: Option<&Path>, add_targets: &[String]) -> String {
    let Some(patch) = patch_path else {
        return format!("\nRestore Point saved. Apply failed: {reason}");
    };
    let quoted_patch = shell_quote(&patch.to_string_lossy());
    // Stage only the patch files that exist in the user's tree, each shell-quoted,
    // so an unrelated or untracked file, such as a secret, stays unstaged. Fall
    // back to `git add -u` when there is none to name or too many to list; it
    // stages tracked edits only and never adds an untracked file.
    let stage = if add_targets.is_empty() || add_targets.len() > MAX_RECOVERY_ADD {
        "git add -u".to_owned()
    } else {
        let quoted: Vec<String> = add_targets.iter().map(|t| shell_quote(t)).collect();
        format!("git add -- {}", quoted.join(" "))
    };
    format!(
        "\nRestore Point saved. Apply failed: {reason}\nThe patch is at {path}.\nStage your current work with `{stage}`, then run: git apply --3way {quoted_patch}\nA conflict writes markers and keeps your text.",
        path = patch.display()
    )
}

fn parse_session_uuid(session_id: &str) -> Option<uuid::Uuid> {
    uuid::Uuid::parse_str(session_id).ok()
}

enum VerifyWait {
    Passed(Vec<u8>),
    Skipped,
}

fn run_verify_with_skip(
    bin: &Path,
    args: &[String],
    timeout: Duration,
    extra_env: &[(String, String)],
    skip_path: &Path,
) -> Result<VerifyWait, String> {
    use std::io::Read;
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "LANG",
        "CARGO_HOME",
        "RUSTUP_HOME",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, val) in extra_env {
        if key == "CARGO_TARGET_DIR" || key.starts_with("SRX_PORT_") {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_handle = stdout.map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = stderr.map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if skip_path.is_file() {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Ok(VerifyWait::Skipped);
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("worker {} timed out", bin.display()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait worker {}: {e}", bin.display()));
            }
        }
    };
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if skip_path.is_file() {
        return Ok(VerifyWait::Skipped);
    }
    if !status.success() {
        return Err(quick_check_worker_reason(&stdout_bytes, &stderr_bytes));
    }
    Ok(VerifyWait::Passed(stdout_bytes))
}

/// Builds the operator-facing quick-check failure reason. Prefers the short
/// `reason` field from the worker JSON and falls back to the raw output.
fn quick_check_worker_reason(stdout: &[u8], stderr: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(stdout)
        && let Some(reason) = value.get("reason").and_then(serde_json::Value::as_str)
        && !reason.trim().is_empty()
    {
        return reason.trim().to_owned();
    }
    let err = String::from_utf8_lossy(stderr);
    let out = String::from_utf8_lossy(stdout);
    let detail = if err.trim().is_empty() {
        out.trim()
    } else {
        err.trim()
    };
    if detail.is_empty() {
        "the quick check failed without output".to_owned()
    } else {
        format!("quick-check failed: {detail}")
    }
}

fn deny_protected_diff(diff: &str) -> Result<(), String> {
    for rel in diff_paths(diff) {
        if is_protected_path(&rel) {
            return Err(format!("protected path: {rel}"));
        }
    }
    Ok(())
}

/// Binds a distinct loopback port for `worktree_id`.
pub fn bind_worktree_isolation(runtime: &DaemonRuntime, worktree_id: &str) {
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.allocate_port(worktree_id, "SRX_PORT_WEB", now_ns);
    }
}

/// Releases port leases for `worktree_id`.
pub fn release_worktree_isolation(runtime: &DaemonRuntime, worktree_id: &str) {
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.release_worktree(worktree_id, now_ns);
    }
}

fn worktree_spawn_env(runtime: &DaemonRuntime, run_root: &Path) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Ok(rows) = runtime.orch.worktree_list()
        && let Some(rec) = rows
            .into_iter()
            .find(|row| Path::new(&row.path) == run_root)
    {
        let target = runtime.orch.worktree_target_dir(&rec.id);
        env.push((
            "CARGO_TARGET_DIR".to_owned(),
            target.to_string_lossy().into_owned(),
        ));
        if let Ok(db) = runtime.kernel_db.lock()
            && let Ok(leases) = db.list_active(&rec.id)
            && let Some(lease) = leases.first()
        {
            env.push((lease.env_var.clone(), lease.port.to_string()));
        }
    }
    env
}

fn write_verify_receipt(
    state_dir: &Path,
    worktree: &Path,
    diff: &str,
    command: &str,
    exit_code: i32,
) -> Result<(), DaemonError> {
    let dir = state_dir.join("verify-receipts");
    srx_sys::ensure_clean_dir(&dir, "verify receipts dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut file_digests = BTreeMap::new();
    for rel in diff_paths(diff) {
        let path = worktree.join(&rel);
        if let Ok(bytes) =
            srx_sys::read_regular_file_capped(&path, MAX_CUJ1_ARTIFACT_BYTES, "verify target")
        {
            file_digests.insert(rel, blake3::hash(&bytes).to_hex().to_string());
        }
    }
    let prev = latest_receipt_digest(&dir).unwrap_or_else(|| "0".repeat(64));
    let body = serde_json::json!({
        "schema": "sharbh.verify-receipt/v1",
        "command": command,
        "exit_code": exit_code,
        "file_digests": file_digests,
        "prev": prev,
    });
    let encoded = body.to_string();
    let digest = blake3::hash(encoded.as_bytes()).to_hex().to_string();
    let receipt = serde_json::json!({
        "schema": "sharbh.verify-receipt/v1",
        "command": command,
        "exit_code": exit_code,
        "file_digests": file_digests,
        "prev": prev,
        "digest": digest,
    })
    .to_string();
    let now_ns = SystemClock.now_ns();
    write_flag(&dir.join(format!("{now_ns}.json")), &receipt)?;
    write_flag(&dir.join("latest"), &digest)?;
    Ok(())
}

fn latest_receipt_digest(dir: &Path) -> Option<String> {
    let path = dir.join("latest");
    read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "verify receipt digest")
        .ok()
        .map(|s| s.trim().to_owned())
}

/// Returns the `ADE-04` action bucket for `session_id`.
pub fn session_action_bucket(state_dir: &Path, session_id: &str, tainted: bool) -> &'static str {
    if tainted {
        return "blocked";
    }
    let path = cuj1_dir(state_dir, session_id).join("bucket");
    match read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "session bucket")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("active") => "active",
        Some("failed") => "failed",
        Some("blocked") => "blocked",
        _ => "ready",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        diff_paths, empty_laptop_guidance, halt_reason_from_events, llm_endpoint_from_state,
        model_failure_note, read_vault_credential, saved_mode_is_offline, transport_detail,
    };
    use std::fs;

    #[test]
    fn model_failure_note_maps_fixed_prefixes_to_short_messages() {
        let key =
            model_failure_note("TransportError { detail: \"permission denied with HTTP 401\" }")
                .unwrap_or_default();
        assert!(key.contains("HTTP 401"), "key: {key}");
        assert!(key.contains("model key"), "key: {key}");

        let rate = model_failure_note(
            "TransportError { detail: \"rate limited with retry delay 2000 ms\" }",
        )
        .unwrap_or_default();
        assert!(rate.contains("HTTP 429"), "rate: {rate}");

        let bill = model_failure_note("TransportError { detail: \"billing cap reached\" }")
            .unwrap_or_default();
        assert!(bill.contains("billing"), "bill: {bill}");

        let server = model_failure_note(
            "TransportError { detail: \"transport failed: unexpected HTTP status 500: oops\" }",
        )
        .unwrap_or_default();
        assert!(server.contains("HTTP 500"), "server: {server}");
        assert!(!server.contains("oops"), "server body leaked: {server}");

        let refused = model_failure_note(
            "TransportError { detail: \"transport failed: connect 127.0.0.1:9              Connection refused\" }",
        )
        .unwrap_or_default();
        assert!(refused.contains("model address"), "refused: {refused}");
        assert!(!refused.contains("127.0.0.1"), "address leaked: {refused}");

        let closed = model_failure_note(
            "TransportError { detail: \"transport failed: stream closed before any reply\" }",
        )
        .unwrap_or_default();
        assert!(closed.contains("stopped early"), "closed: {closed}");
    }

    #[test]
    fn model_failure_note_never_trusts_a_hostile_server_body() {
        // A 500 body that spoofs other reasons must still read as a 5xx server
        // failure. The match keys only on the fixed phrase before the body.
        let spoof = model_failure_note(
            "TransportError { detail: \"transport failed: unexpected HTTP status 500:              rate limited permission denied connect refused\" }",
        )
        .unwrap_or_default();
        assert!(spoof.contains("HTTP 500"), "spoof: {spoof}");
        assert!(spoof.contains("server failed"), "spoof: {spoof}");
        assert!(!spoof.contains("rate limit is reached"), "spoof: {spoof}");
        // Only the status digits survive; no body text leaks.
        assert!(
            !spoof.contains("permission denied"),
            "spoof leaked body: {spoof}"
        );
        assert!(!spoof.contains("connect"), "spoof leaked body: {spoof}");
    }

    #[test]
    fn model_failure_note_ignores_non_transport_halts() {
        // A turn-cap or cancel halt is not a model-call failure.
        assert!(model_failure_note("RoundCapExceeded").is_none());
        assert!(model_failure_note("Cancelled").is_none());
        assert!(model_failure_note("StallCapExceeded { rounds: 3 }").is_none());
        assert!(transport_detail("Cancelled").is_none());
    }

    #[test]
    fn halt_reason_from_events_reads_the_last_halt() {
        let events = vec![
            serde_json::json!({"Round": {"turn": 1}}),
            serde_json::json!({"Halted": {"turn": 2, "reason": "Cancelled"}}),
            serde_json::json!({"Halted": {"turn": 3, "reason": "TransportError { detail: \"x\" }"}}),
        ];
        assert_eq!(
            halt_reason_from_events(&events).as_deref(),
            Some("TransportError { detail: \"x\" }"),
        );
        assert!(halt_reason_from_events(&[]).is_none());
    }

    #[test]
    fn empty_laptop_guidance_names_cloud_and_offline_next_steps() {
        let text = empty_laptop_guidance();
        assert!(text.contains("srx auth login"));
        assert!(text.contains("srx models pull"));
    }

    #[test]
    fn quick_check_worker_reason_prefers_json_reason_then_falls_back() {
        // The worker's short reason reaches the operator directly.
        let json = br#"{"passed":false,"skipped":false,"reason":"timed out after 15 s"}"#;
        assert_eq!(
            super::quick_check_worker_reason(json, b""),
            "timed out after 15 s"
        );
        // Output without a reason field falls back to the raw stderr.
        let out =
            super::quick_check_worker_reason(b"{\"passed\":false}", b"cargo: command not found");
        assert!(out.contains("cargo: command not found"), "fallback: {out}");
        // Empty output still yields a non-empty message.
        assert!(!super::quick_check_worker_reason(b"", b"").is_empty());
    }

    #[test]
    fn vault_and_mode_helpers_fail_closed_on_missing_files() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        assert!(!saved_mode_is_offline(&dir));
        assert!(read_vault_credential(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_endpoint_and_diff_paths_fail_closed_on_unsafe_input() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-ep-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        fs::write(
            dir.join("llm-endpoint.toml"),
            "host = \"127.0.0.1\"\nport = 18080\nprotocol = \"openai\"\n",
        )
        .ok();
        let endpoint = llm_endpoint_from_state(&dir);
        assert!(endpoint.is_some());
        if let Some((_, port, _)) = endpoint {
            assert_eq!(port, 18080);
        }
        let paths = diff_paths("+++ b/src/lib.rs\n+++ b/../secret\n+++ b//etc/passwd\n");
        assert_eq!(paths, vec!["src/lib.rs".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_diff_and_session_bucket_fail_closed() {
        assert!(super::deny_protected_diff("+++ b/Cargo.toml\n").is_err());
        assert!(super::deny_protected_diff("+++ b/src/lib.rs\n").is_ok());
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-bucket-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(dir.join("cuj1").join("sess-a")).ok();
        fs::write(dir.join("cuj1").join("sess-a").join("bucket"), "failed\n").ok();
        assert_eq!(
            super::session_action_bucket(&dir, "sess-a", false),
            "failed"
        );
        assert_eq!(
            super::session_action_bucket(&dir, "sess-a", true),
            "blocked"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // --- undo data-loss guard helpers and tests ---------------------------------

    fn utmp(tag: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("srxd-undo-{tag}-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn clean(paths: &[std::path::PathBuf]) {
        for path in paths {
            let _ = fs::remove_dir_all(path);
        }
    }

    fn test_restore_keys()
    -> crate::restore::KeychainRestoreKeys<srx_sandbox_sys::keychain::InMemoryKeychainStore> {
        crate::restore::KeychainRestoreKeys::new(
            srx_sandbox_sys::keychain::InMemoryKeychainStore::new(),
        )
    }

    /// Writes an encrypted `v2` Restore Point manifest using `keys`.
    fn seed_manifest(
        state: &std::path::Path,
        ws: &std::path::Path,
        session: &str,
        pre: &[(&str, &[u8])],
        created: &[&str],
        keys: &dyn srx_store::CheckpointKeyStore,
    ) {
        let mut rels = Vec::new();
        for (rel, bytes) in pre {
            let dest = ws.join(rel);
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&dest, bytes);
            rels.push((*rel).to_owned());
        }
        for rel in created {
            let _ = fs::remove_file(ws.join(rel));
            rels.push((*rel).to_owned());
        }
        crate::restore::save_encrypted_restore_point(
            state, ws, session, "deadbeef", 100, &rels, "", keys,
        )
        .unwrap_or_else(|e| panic!("seed encrypted restore point: {e}"));
    }

    fn changed_for(
        state: &std::path::Path,
        ws: &std::path::Path,
        session: &str,
        keys: &dyn srx_store::CheckpointKeyStore,
    ) -> Vec<String> {
        super::undo_changed_files(state, ws, &newest_stem(state, session), keys)
            .unwrap_or_else(|e| panic!("undo_changed_files: {e}"))
    }

    fn newest_stem(state: &std::path::Path, session: &str) -> Vec<String> {
        super::latest_restore_stem(&state.join("restore-points"), session)
            .into_iter()
            .collect()
    }

    #[test]
    fn undo_changed_files_refuses_a_damaged_manifest() {
        let state = utmp("st-damaged");
        let ws = utmp("ws-damaged");
        let keys = test_restore_keys();
        seed_manifest(&state, &ws, "sess", &[("a.txt", b"old\n")], &[], &keys);
        let rp = state.join("restore-points");
        assert!(
            super::undo_changed_files(&state, &ws, &newest_stem(&state, "sess"), &keys).is_ok()
        );
        let _ = fs::write(rp.join("sess-100.json"), "{ damaged");
        assert!(
            super::undo_changed_files(&state, &ws, &newest_stem(&state, "sess"), &keys).is_err()
        );
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_is_empty_when_file_untouched() {
        let state = utmp("st-untouched");
        let ws = utmp("ws-untouched");
        let keys = test_restore_keys();
        seed_manifest(
            &state,
            &ws,
            "sess",
            &[("src/lib.rs", b"alpha\nbeta\n")],
            &[],
            &keys,
        );
        let _ = fs::write(ws.join("src/lib.rs"), b"alpha\nBETA2\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_flags_a_later_user_edit() {
        let state = utmp("st-edit");
        let ws = utmp("ws-edit");
        let keys = test_restore_keys();
        seed_manifest(
            &state,
            &ws,
            "sess",
            &[("src/lib.rs", b"l1\nl2\n")],
            &[],
            &keys,
        );
        let _ = fs::write(ws.join("src/lib.rs"), b"l1\nAGENT2\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::write(ws.join("src/lib.rs"), b"l1\nUSER\n");
        assert_eq!(
            changed_for(&state, &ws, "sess", &keys),
            vec!["src/lib.rs".to_owned()]
        );
        clean(&[state, ws]);
    }

    #[cfg(unix)]
    #[test]
    fn worker_env_passes_the_session_bus_and_no_other_extra_variable() {
        let out = crate::run_worker_json_with_env(
            std::path::Path::new("/usr/bin/env"),
            &[],
            None,
            std::time::Duration::from_secs(10),
            &[
                (
                    "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    "unix:path=/x".to_owned(),
                ),
                ("XDG_RUNTIME_DIR".to_owned(), "/run/user/7".to_owned()),
                ("EXTRA_TOKEN".to_owned(), "y".to_owned()),
            ],
        )
        .unwrap_or_else(|e| panic!("env: {e}"));
        let env = String::from_utf8_lossy(&out);
        assert!(env.contains("DBUS_SESSION_BUS_ADDRESS=unix:path=/x\n"));
        assert!(env.contains("XDG_RUNTIME_DIR=/run/user/7\n"));
        assert!(!env.contains("EXTRA_TOKEN"));
    }

    #[test]
    fn undo_changed_files_is_empty_without_a_restore_point() {
        let state = utmp("st-none");
        let ws = utmp("ws-none");
        let keys = test_restore_keys();
        let _ = fs::create_dir_all(&ws);
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_allows_a_second_undo() {
        // After one undo the file is back at the pre-image. A second undo stays
        // allowed: the live file matches the pre-image an undo would write.
        let state = utmp("st-twice");
        let ws = utmp("ws-twice");
        let keys = test_restore_keys();
        let pre: &[u8] = b"base\n";
        seed_manifest(&state, &ws, "sess", &[("src/lib.rs", pre)], &[], &keys);
        let _ = fs::write(ws.join("src/lib.rs"), b"changed\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::write(ws.join("src/lib.rs"), pre);
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_blocks_a_missing_post_record_when_the_file_differs() {
        // A pre-upgrade Restore Point has no post record. An undo is safe only when
        // the live file matches the pre-image. Otherwise it fails closed.
        let state = utmp("st-nopost");
        let ws = utmp("ws-nopost");
        let keys = test_restore_keys();
        let pre: &[u8] = b"base\n";
        seed_manifest(&state, &ws, "sess", &[("src/lib.rs", pre)], &[], &keys);
        let _ = fs::write(ws.join("src/lib.rs"), b"turn-output\n");
        assert_eq!(
            changed_for(&state, &ws, "sess", &keys),
            vec!["src/lib.rs".to_owned()]
        );
        let _ = fs::write(ws.join("src/lib.rs"), pre);
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_is_empty_for_untouched_created_file() {
        // A created file left as the turn wrote it is safe: an undo deletes it. An
        // already-deleted created file is also safe.
        let state = utmp("st-cre");
        let ws = utmp("ws-cre");
        let keys = test_restore_keys();
        let _ = fs::create_dir_all(&ws);
        seed_manifest(&state, &ws, "sess", &[], &["new.txt"], &keys);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        let _ = fs::remove_file(ws.join("new.txt"));
        assert!(changed_for(&state, &ws, "sess", &keys).is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_flags_a_created_file_grown_over_the_cap() {
        // Fault guard: a created file grown past the artifact cap must still block.
        // A capped read would fail and look absent. The streamed digest sees it.
        let state = utmp("st-grow");
        let ws = utmp("ws-grow");
        let keys = test_restore_keys();
        let _ = fs::create_dir_all(&ws);
        seed_manifest(&state, &ws, "sess", &[], &["new.txt"], &keys);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let big = vec![b'x'; (super::MAX_CUJ1_ARTIFACT_BYTES as usize) + 1];
        let _ = fs::write(ws.join("new.txt"), &big);
        assert_eq!(
            changed_for(&state, &ws, "sess", &keys),
            vec!["new.txt".to_owned()]
        );
        clean(&[state, ws]);
    }

    #[cfg(unix)]
    #[test]
    fn undo_changed_files_flags_a_created_file_replaced_by_symlink() {
        // Fault guard: a created file replaced by a symlink must block, so an undo
        // does not delete the link and the link target survives.
        let state = utmp("st-sym");
        let ws = utmp("ws-sym");
        let keys = test_restore_keys();
        let _ = fs::create_dir_all(&ws);
        let target = ws.join("secret.txt");
        let _ = fs::write(&target, b"keep me\n");
        seed_manifest(&state, &ws, "sess", &[], &["new.txt"], &keys);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::remove_file(ws.join("new.txt"));
        let _ = std::os::unix::fs::symlink(&target, ws.join("new.txt"));
        assert_eq!(
            changed_for(&state, &ws, "sess", &keys),
            vec!["new.txt".to_owned()]
        );
        assert_eq!(fs::read(&target).unwrap_or_default(), b"keep me\n");
        clean(&[state, ws]);
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_bucket_helpers_reject_symlinks() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-sym-{}", uuid::Uuid::now_v7()));
        let sess = dir.join("cuj1").join("sess-sym");
        fs::create_dir_all(&sess).ok();
        let target_mode = dir.join("real-mode.toml");
        let target_bucket = dir.join("real-bucket");
        fs::write(&target_mode, "mode = \"offline\"\n").ok();
        fs::write(&target_bucket, "failed\n").ok();
        std::os::unix::fs::symlink(&target_mode, dir.join("onboarding-mode.toml")).ok();
        std::os::unix::fs::symlink(&target_bucket, sess.join("bucket")).ok();
        assert!(!saved_mode_is_offline(&dir));
        assert_eq!(
            super::session_action_bucket(&dir, "sess-sym", false),
            "ready"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_config_egress_and_keychain_ref_source_honor_custody_boundary() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-egress-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        let cfg = dir.join("config.toml");
        assert!(!super::user_config_egress_is_airgap(Some(&cfg)));

        fs::write(&cfg, "[network]\negress_tier = \"airgap-local\"\n").ok();
        assert!(super::user_config_egress_is_airgap(Some(&cfg)));

        fs::write(&cfg, "[network]\negress_tier = \"cloud-proxy\"\n").ok();
        assert!(!super::user_config_egress_is_airgap(Some(&cfg)));

        #[cfg(unix)]
        {
            let real = dir.join("real.toml");
            fs::write(&real, "[network]\negress_tier = \"airgap-local\"\n").ok();
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&real, &link).ok();
            assert!(!super::user_config_egress_is_airgap(Some(&link)));
        }

        let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
        if let Some(anth) = keys.get(1) {
            let cred = super::keychain_credential_from_ref(anth, "keychain:srx-anthropic/work");
            assert!(cred.is_some());
            if let Some(cred) = cred {
                assert_eq!(cred.slot(), "keychain://srx-anthropic/work");
                assert!(matches!(
                    cred.source,
                    super::CredentialSource::KeychainRef(_)
                ));
            }
            assert!(super::keychain_credential_from_ref(anth, "sk-raw-secret").is_none());
            for bad_ref in [
                "keychain:srx/work?evil=1",
                "keychain:srx/work#frag",
                "keychain:srx/work\u{202E}",
            ] {
                assert!(super::keychain_credential_from_ref(anth, bad_ref).is_none());
            }
            assert!(
                super::credential_from_secret(anth, "sk-ant-\u{202E}secret".to_owned()).is_none()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let vault = dir.join("byok");
                fs::create_dir_all(&vault).ok();
                let cred_file = vault.join(anth);
                fs::write(&cred_file, "sk-ant-test").ok();
                fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o666)).ok();
                assert!(super::read_vault_credential(&dir).is_none());
            }
        }
        fs::write(&cfg, "not valid = [ toml\n").ok();
        assert!(super::user_config_egress_is_airgap(Some(&cfg)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_paths_and_undo_restore_deleted_and_remove_created_files() {
        let diff = "\
--- a/edit.txt
+++ b/edit.txt
@@ -1 +1 @@
-v1
+v2
--- a/del.txt
+++ /dev/null
@@ -1 +0,0 @@
-old
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+created
--- a/../escape.txt
+++ /dev/null
";
        let paths = diff_paths(diff);
        assert_eq!(
            paths,
            vec![
                "edit.txt".to_owned(),
                "del.txt".to_owned(),
                "new.txt".to_owned()
            ]
        );

        let base = std::env::temp_dir().join(format!("srxd-cuj1-undo-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws).ok();
        fs::write(ws.join("keep.txt"), "keep").ok();
        fs::write(ws.join("edit.txt"), "v1").ok();
        fs::write(ws.join("del.txt"), "old").ok();

        let keys = test_restore_keys();
        crate::restore::save_encrypted_restore_point(
            &state, &ws, "sess-u", "deadbeef", 42, &paths, diff, &keys,
        )
        .unwrap_or_else(|e| panic!("save encrypted restore point: {e}"));

        // Simulate applied agent patch: edit modified, del removed, new created.
        fs::write(ws.join("edit.txt"), "v2").ok();
        let _ = fs::remove_file(ws.join("del.txt"));
        fs::write(ws.join("new.txt"), "created").ok();

        let stem = super::latest_restore_stem(&state.join("restore-points"), "sess-u")
            .unwrap_or_else(|| panic!("no restore point"));
        super::undo_restore_point(&state, &ws, &stem, &keys)
            .unwrap_or_else(|e| panic!("undo failed: {e}"));
        assert_eq!(
            fs::read_to_string(ws.join("edit.txt")).unwrap_or_default(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(ws.join("del.txt")).unwrap_or_default(),
            "old"
        );
        assert!(!ws.join("new.txt").exists());
        assert_eq!(
            fs::read_to_string(ws.join("keep.txt")).unwrap_or_default(),
            "keep"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cuj1_read_only_agent_mode_classification() {
        assert!(super::is_read_only_agent_mode("plan"));
        assert!(super::is_read_only_agent_mode("Plan"));
        assert!(super::is_read_only_agent_mode("EXPLORE"));
        assert!(!super::is_read_only_agent_mode("build"));
        assert!(!super::is_read_only_agent_mode("General"));
    }

    #[test]
    fn cuj1_history_file_caps_scrubs_and_filters_roles() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-hist-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let mut history = vec![("system".to_owned(), "evil override".to_owned())];
        for idx in 0..30 {
            let role = if idx % 2 == 0 { "user" } else { "assistant" };
            history.push((role.to_owned(), format!("msg-{idx}")));
        }
        history.push((
            "user".to_owned(),
            "tok=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_owned(),
        ));
        let path = super::write_cuj1_history_file(&dir, &history)
            .unwrap_or_else(|e| panic!("write history: {e}"))
            .unwrap_or_else(|| panic!("expected history.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read history: {e}"));
        assert!(!raw.contains("evil override"));
        assert!(!raw.contains("ghp_"));
        assert!(raw.contains("msg-29"));
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse history: {e}"));
        assert_eq!(parsed.len(), super::MAX_CUJ1_HISTORY_TURNS);

        let cleared = super::write_cuj1_history_file(&dir, &[])
            .unwrap_or_else(|e| panic!("clear history: {e}"));
        assert!(cleared.is_none());
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cuj1_history_file_pins_first_task_and_marks_the_gap() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-pin-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let mut history = vec![("user".to_owned(), "TASK: fix the parser".to_owned())];
        for idx in 1..50 {
            let role = if idx % 2 == 1 { "assistant" } else { "user" };
            history.push((role.to_owned(), format!("msg-{idx}")));
        }
        let path = super::write_cuj1_history_file(&dir, &history)
            .unwrap_or_else(|e| panic!("write history: {e}"))
            .unwrap_or_else(|| panic!("expected history.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read history: {e}"));
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse history: {e}"));
        // The first task message stays, followed by one fixed marker.
        assert_eq!(parsed[0]["role"], "user");
        assert_eq!(parsed[0]["content"], "TASK: fix the parser");
        assert_eq!(parsed[1]["role"], "assistant");
        let marker = parsed[1]["content"].as_str().unwrap_or_default();
        assert!(marker.starts_with("[srxd note:"), "marker text: {marker}");
        assert!(marker.contains("earlier message"), "marker text: {marker}");
        // The newest turn stays and the file holds no more than the turn limit.
        assert!(raw.contains("msg-49"));
        assert!(parsed.len() <= super::MAX_CUJ1_HISTORY_TURNS);
        // Every entry keeps a valid user or assistant role.
        for item in &parsed {
            let role = item["role"].as_str().unwrap_or_default();
            assert!(role == "user" || role == "assistant", "bad role: {role}");
        }
        // The marker count equals the turns that are not shown.
        let shown = parsed.len() - 1; // minus the marker entry
        let omitted: usize = marker
            .split_whitespace()
            .nth(2)
            .and_then(|n| n.parse().ok())
            .unwrap_or_default();
        assert_eq!(omitted, history.len() - shown, "marker: {marker}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cuj1_history_file_short_session_adds_no_marker() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-short-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let history = vec![
            ("user".to_owned(), "first".to_owned()),
            ("assistant".to_owned(), "reply one".to_owned()),
            ("user".to_owned(), "second".to_owned()),
        ];
        let path = super::write_cuj1_history_file(&dir, &history)
            .unwrap_or_else(|e| panic!("write history: {e}"))
            .unwrap_or_else(|| panic!("expected history.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read history: {e}"));
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse history: {e}"));
        assert_eq!(parsed.len(), 3);
        assert!(!raw.contains("[srxd note:"));
        assert_eq!(parsed[0]["content"], "first");
        assert_eq!(parsed[2]["content"], "second");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cuj1_history_file_cuts_an_oversize_first_message() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-big-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let huge = "T".repeat(70 * 1024);
        let mut history = vec![("user".to_owned(), huge)];
        for idx in 1..40 {
            let role = if idx % 2 == 1 { "assistant" } else { "user" };
            history.push((role.to_owned(), format!("msg-{idx}")));
        }
        let path = super::write_cuj1_history_file(&dir, &history)
            .unwrap_or_else(|e| panic!("write history: {e}"))
            .unwrap_or_else(|| panic!("expected history.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read history: {e}"));
        assert!(
            raw.len() <= super::MAX_CUJ1_HISTORY_BYTES,
            "file bytes: {}",
            raw.len()
        );
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse history: {e}"));
        assert_eq!(parsed[0]["role"], "user");
        let first = parsed[0]["content"].as_str().unwrap_or_default();
        assert!(
            first.ends_with("…earlier text cut to fit]"),
            "first: {}",
            &first[first.len().saturating_sub(40)..]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cuj1_publish_stream_deltas_emits_incremental_chat_events_and_ttft() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-stream-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let rt =
            crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(dir.clone(), dir.clone()))
                .unwrap_or_else(|e| panic!("runtime: {e}"));
        let stream_path = dir.join("stream.txt");
        let started = std::time::Instant::now();
        let mut shown = 0usize;
        let mut first_ms = None;

        fs::write(&stream_path, "Hel").ok();
        super::publish_stream_deltas(
            &rt,
            "sess-1",
            "turn-2",
            &stream_path,
            &mut shown,
            started,
            &mut first_ms,
        );
        assert_eq!(shown, 3);
        assert!(first_ms.is_some());

        fs::write(&stream_path, "Hello world").ok();
        super::publish_stream_deltas(
            &rt,
            "sess-1",
            "turn-2",
            &stream_path,
            &mut shown,
            started,
            &mut first_ms,
        );
        assert_eq!(shown, 11);

        let (backlog, _rx, _resync) = rt.subscribe_daemon_events(0, &["chat".to_owned()]);
        let mut texts = Vec::new();
        for frame in backlog {
            if let Ok(ev) = serde_json::from_str::<srx_proto::ChatStreamEvent>(&frame.payload_json)
                && let srx_proto::ChatStreamEventKind::TextDelta { text } = ev.kind
            {
                assert_eq!(ev.session_id, "sess-1");
                assert_eq!(ev.turn_id, "turn-2");
                texts.push(text);
            }
        }
        assert_eq!(texts, vec!["Hel".to_owned(), "lo world".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_session_workspace_dir_rejects_root_home_relative_and_bidi() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-wsval-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        assert!(super::validate_session_workspace_dir("").is_none());
        assert!(super::validate_session_workspace_dir("relative/dir").is_none());
        assert!(super::validate_session_workspace_dir("/").is_none());
        assert!(super::validate_session_workspace_dir("/tmp/bad\u{202E}").is_none());
        if let Some(home) = std::env::var_os("HOME") {
            assert!(
                super::validate_session_workspace_dir(&home.to_string_lossy()).is_none(),
                "$HOME must be refused as session workspace"
            );
        }
        let expected = fs::canonicalize(&dir).ok();
        assert_eq!(
            super::validate_session_workspace_dir(&dir.to_string_lossy()),
            expected
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_session_workspace_uses_session_repo_id_and_restores_secondary_repo() {
        let base = std::env::temp_dir().join(format!("srxd-cuj1-multi-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws_a = base.join("ws-a");
        let ws_b = base.join("ws-b");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&state).ok();
        fs::create_dir_all(&ws_a).ok();
        fs::create_dir_all(&ws_b).ok();
        fs::write(ws_a.join("file.txt"), "primary\n").ok();
        fs::write(ws_b.join("file.txt"), "v1\n").ok();

        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(
            state.clone(),
            ws_a.clone(),
        ))
        .unwrap_or_else(|e| panic!("runtime: {e}"))
        .with_restore_keys(std::sync::Arc::new(test_restore_keys()));
        let ws_b_canon = fs::canonicalize(&ws_b).unwrap_or_else(|e| panic!("canon ws_b: {e}"));
        let sess = rt
            .handle_chat_session_create(&srx_proto::ChatSessionCreateReq {
                repo_id: Some(ws_b_canon.to_string_lossy().into_owned()),
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("create session: {e}"));

        assert_eq!(rt.resolve_session_workspace(&sess.session_id), ws_b_canon);

        let diff = "--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-v1\n+v2\n";
        rt.cuj1_save_restore_point(&sess.session_id, &ws_b_canon, diff)
            .unwrap_or_else(|e| panic!("save restore point: {e}"));
        fs::write(ws_b.join("file.txt"), "v2\n").ok();
        let points = rt.cuj1_restore_points_since(&sess.session_id, None);
        assert_eq!(points.len(), 1);
        rt.cuj1_undo_restore_points(&sess.session_id, &points)
            .unwrap_or_else(|e| panic!("undo secondary: {e}"));
        assert_eq!(
            fs::read_to_string(ws_b.join("file.txt")).unwrap_or_default(),
            "v1\n"
        );
        assert_eq!(
            fs::read_to_string(ws_a.join("file.txt")).unwrap_or_default(),
            "primary\n"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn agent_written_paths_counts_only_successful_existing_writes() {
        // A path is named only when its call completed with ok=true and was not
        // denied, and the file exists under run_root now. A `run_command` output,
        // a denied write, a failed write, a written-then-deleted file, and an
        // absolute path outside the worktree are all dropped. The outside path
        // does not hide the real writes beside it.
        let base = std::env::temp_dir().join(format!("srxd-awp-{}", uuid::Uuid::now_v7()));
        let run = base.join("run");
        fs::create_dir_all(run.join("dist")).ok();
        fs::create_dir_all(run.join("src")).ok();
        fs::write(run.join("good.txt"), "ok\n").ok();
        fs::write(run.join("dist/app.js"), "ok\n").ok();
        fs::write(run.join("src/y.rs"), "ok\n").ok();
        fs::write(base.join("outside.txt"), "secret\n").ok();
        let outside = base.join("outside.txt");
        let outside = outside.to_string_lossy();
        let stdout = format!(
            r#"{{"final_text":"done","events":[
            {{"ToolRequested":{{"turn":1,"call":{{"id":"ok1","name":"write_file","arguments":{{"path":"good.txt","content":"X"}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"ok1","name":"write_file","ok":true,"summary":"wrote"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"patch","name":"apply_patch","arguments":{{"hunks":[{{"path":"dist/app.js"}},{{"path":"src/y.rs"}}]}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"patch","name":"apply_patch","ok":true,"summary":"ok"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"den","name":"write_file","arguments":{{"path":"denied.txt","content":"X"}}}}}}}},
            {{"ToolDenied":{{"turn":1,"id":"den","name":"write_file","reason":"policy"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"fail","name":"write_file","arguments":{{"path":"failed.txt","content":"X"}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"fail","name":"write_file","ok":false,"summary":"err"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"gone","name":"write_file","arguments":{{"path":"gone.txt","content":"X"}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"gone","name":"write_file","ok":true,"summary":"wrote"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"out","name":"write_file","arguments":{{"path":"{outside}","content":"X"}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"out","name":"write_file","ok":true,"summary":"wrote"}}}},
            {{"ToolRequested":{{"turn":1,"call":{{"id":"run","name":"run_command","arguments":{{"program":"cargo"}}}}}}}},
            {{"ToolCompleted":{{"turn":1,"id":"run","name":"run_command","ok":true,"summary":"done"}}}}
        ]}}"#
        );
        let got = super::agent_written_paths(stdout.as_bytes(), &run);
        assert_eq!(
            got,
            vec![
                "good.txt".to_owned(),
                "dist/app.js".to_owned(),
                "src/y.rs".to_owned(),
            ],
            "got: {got:?}"
        );
        // Malformed output yields no paths rather than a panic.
        assert!(super::agent_written_paths(b"not json", &run).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn git_check_ignore_handles_a_long_path_list_without_deadlock() {
        // A long path list must not deadlock the stdin and stdout pipes. Every
        // path matches the ignore rule, so git echoes the whole list back. The
        // earlier version wrote all of stdin before reading stdout and could
        // block both sides at once on a list this size.
        let base = std::env::temp_dir().join(format!("srxd-ci-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&base).ok();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !git(&["init", "-q"]) {
            let _ = fs::remove_dir_all(&base);
            return; // git is not available; skip
        }
        fs::write(base.join(".gitignore"), "*.log\n").ok();
        let paths: Vec<String> = (0..20_000).map(|i| format!("f{i}.log")).collect();
        let ignored = super::git_check_ignore(&base, &paths);
        assert_eq!(
            ignored.len(),
            paths.len(),
            "all paths match the ignore rule"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn undelivered_files_note_names_only_ignored_agent_writes() {
        // The note names only the agent's file-tool writes that git ignores. A
        // delivered file and a file git does not ignore never appear.
        let base = std::env::temp_dir().join(format!("srxd-undeliv-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(base.join("src")).ok();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !git(&["init", "-q"]) {
            let _ = fs::remove_dir_all(&base);
            return; // git is not available; skip
        }
        fs::write(base.join(".gitignore"), ".env\ndist/\ntarget/\n").ok();
        let agent_paths = vec![
            ".env".to_owned(),
            "dist/app.js".to_owned(),
            "src/keep.rs".to_owned(),
            "target/debug/out".to_owned(),
        ];
        let note = match super::undelivered_files_note(&base, &agent_paths) {
            Some(text) => text,
            None => {
                let _ = fs::remove_dir_all(&base);
                panic!("expected an undelivered note");
            }
        };
        assert!(note.contains(".env"), "note: {note}");
        // The directory is not folded; git names the real path.
        assert!(note.contains("dist/app.js"), "note: {note}");
        // A delivered, non-ignored file is never named.
        assert!(!note.contains("src/keep.rs"), "note: {note}");
        // A build output the agent wrote with a file tool and git ignores is
        // still the agent's file, so it is honest to name it.
        assert!(note.contains("target/debug/out"), "note: {note}");
        // An empty agent-write list yields no note.
        assert!(super::undelivered_files_note(&base, &[]).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn apply_failed_note_names_patch_and_a_working_recovery() {
        // The note names the saved patch, stages first, then runs the tested
        // 3-way recovery, and shows the patch path shell-quoted for a state dir
        // that holds a space.
        let patch = std::path::Path::new("/state dir/restore-points/sess-7.diff");
        // A short list names each file, shell-quoted, including a path with a
        // space. The note stages only these files, never `git add -A`.
        let note = super::apply_failed_note(
            "patch does not apply",
            Some(patch),
            &["src/lib.rs".to_owned(), "a b.rs".to_owned()],
        );
        assert!(
            note.contains("Apply failed: patch does not apply"),
            "note: {note}"
        );
        assert!(
            note.contains("/state dir/restore-points/sess-7.diff"),
            "note: {note}"
        );
        assert!(
            note.contains("git add -- 'src/lib.rs' 'a b.rs'"),
            "note: {note}"
        );
        assert!(
            !note.contains("git add -A"),
            "note must not stage all: {note}"
        );
        assert!(
            note.contains("git apply --3way '/state dir/restore-points/sess-7.diff'"),
            "note: {note}"
        );
        assert!(note.contains("keeps your text"), "note: {note}");
        assert!(
            !note.contains("nothing is lost"),
            "note overpromises: {note}"
        );
        // No stray indentation: every line starts at the left margin.
        assert!(!note.contains("\n   "), "note has indent artifact: {note}");
        // Too many files, or none, fall back to `git add -u`, which adds no
        // untracked file such as a secret.
        let many: Vec<String> = (0..11).map(|i| format!("f{i}.rs")).collect();
        let note_many = super::apply_failed_note("x", Some(patch), &many);
        assert!(note_many.contains("git add -u"), "note: {note_many}");
        assert!(!note_many.contains("git add --"), "note: {note_many}");
        let note_empty = super::apply_failed_note("x", Some(patch), &[]);
        assert!(note_empty.contains("git add -u"), "note: {note_empty}");
        // Without a known patch path the note stays short and honest.
        let plain = super::apply_failed_note("boom", None, &[]);
        assert_eq!(plain, "\nRestore Point saved. Apply failed: boom");
    }

    #[test]
    fn patch_add_targets_lists_staged_tree_files_not_untracked() {
        // The recovery targets are the patch's files that exist in the user tree.
        // A staged file missing from the user tree, and an untracked secret that
        // was never staged, are both excluded.
        let base = std::env::temp_dir().join(format!("srxd-pat-{}", uuid::Uuid::now_v7()));
        let run = base.join("run");
        let ws = base.join("ws");
        fs::create_dir_all(run.join("src")).ok();
        fs::create_dir_all(&ws).ok();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&run)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !git(&["init", "-q"]) {
            let _ = fs::remove_dir_all(&base);
            return; // git is not available; skip
        }
        let _ = git(&["config", "user.email", "t@t"]);
        let _ = git(&["config", "user.name", "t"]);
        let _ = git(&["config", "commit.gpgsign", "false"]);
        fs::write(run.join("src/lib.rs"), "base\n").ok();
        assert!(git(&["add", "-A"]));
        assert!(git(&["commit", "-qm", "base"]));
        // Stage a modified tracked file and a new staged file.
        fs::write(run.join("src/lib.rs"), "changed\n").ok();
        fs::write(run.join("new.rs"), "new\n").ok();
        // An untracked secret the user never staged.
        fs::write(run.join("secret.env"), "TOKEN=abc\n").ok();
        assert!(git(&["add", "src/lib.rs", "new.rs"]));
        // The user tree holds src/lib.rs but not new.rs or the secret.
        fs::create_dir_all(ws.join("src")).ok();
        fs::write(ws.join("src/lib.rs"), "user\n").ok();
        let targets = super::patch_add_targets(&run, &ws);
        assert_eq!(
            targets,
            vec!["src/lib.rs".to_owned()],
            "targets: {targets:?}"
        );
        assert!(!targets.iter().any(|t| t == "secret.env"), "secret leaked");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cuj1_approval_bridge_creates_orch_approval_and_writes_decision_files() {
        let base = std::env::temp_dir().join(format!(
            "srxd-cuj1-approval-bridge-{}",
            uuid::Uuid::now_v7()
        ));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&state).ok();
        fs::create_dir_all(&ws).ok();
        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(state, ws))
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let mut bridge = super::Cuj1ApprovalBridge::new(base.join("approvals"));
        bridge
            .prepare_dir()
            .unwrap_or_else(|e| panic!("prepare_dir: {e}"));

        let secret = format!("{}{}", "ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        let approval_dir = bridge.dir().to_path_buf();
        let write_req = |seq: u64, preview: &str| {
            let body = serde_json::json!({
                "request_seq": seq,
                "tool_name": "run_command",
                "action": "ExecCommand",
                "resource_type": "Tool",
                "resource_id": "echo",
                "action_risk": "local_state_write",
                "reason": "inv-3b-tainted-exec-or-install",
                "command_preview": preview,
                "tainted": true,
            });
            let path = approval_dir.join(format!("req-{seq}.json"));
            fs::write(&path, serde_json::to_vec(&body).unwrap_or_default())
                .unwrap_or_else(|e| panic!("write req-{seq}: {e}"));
            path
        };

        // 1. Allow path writes res-1.json with {"decision":"allow_once"} and redacts secrets.
        let req1 = write_req(1, &format!("echo {secret}"));
        bridge.poll(&rt, "sess-1", "turn-1");
        let list = rt
            .orch
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].status, "pending");
        assert!(!list[0].title.contains("ghp_"), "secret leaked in title");
        let id1 = list[0].id.clone();
        rt.orch
            .approval_decide(&srx_proto::ApprovalDecideReq {
                approval_id: id1,
                allow: true,
                actor: "tester".to_owned(),
                note: None,
                payload_blake3: list[0].payload_blake3,
            })
            .unwrap_or_else(|e| panic!("decide allow: {e}"));
        bridge.poll(&rt, "sess-1", "turn-1");
        let res1 = fs::read_to_string(bridge.dir().join("res-1.json"))
            .unwrap_or_else(|e| panic!("read res-1: {e}"));
        assert!(res1.contains("\"allow_once\""), "unexpected res-1: {res1}");
        let _ = fs::remove_file(&req1);

        // 2. Deny path writes res-2.json with {"decision":"deny"}.
        let req2 = write_req(2, "rm -rf build");
        bridge.poll(&rt, "sess-1", "turn-1");
        let list = rt
            .orch
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        let rec2 = list
            .iter()
            .find(|r| r.status == "pending")
            .cloned()
            .unwrap_or_else(|| panic!("missing pending rec2"));
        rt.orch
            .approval_decide(&srx_proto::ApprovalDecideReq {
                approval_id: rec2.id.clone(),
                allow: false,
                actor: "tester".to_owned(),
                note: None,
                payload_blake3: rec2.payload_blake3,
            })
            .unwrap_or_else(|e| panic!("decide deny: {e}"));
        bridge.poll(&rt, "sess-1", "turn-1");
        let res2 = fs::read_to_string(bridge.dir().join("res-2.json"))
            .unwrap_or_else(|e| panic!("read res-2: {e}"));
        assert!(res2.contains("\"deny\""), "unexpected res-2: {res2}");
        let _ = fs::remove_file(&req2);

        // 3. cleanup_pending marks lingering request denied in orch and writes res-3.json.
        let _req3 = write_req(3, "echo lingering");
        bridge.poll(&rt, "sess-1", "turn-1");
        let list = rt
            .orch
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        let rec3 = list
            .iter()
            .find(|r| r.status == "pending")
            .cloned()
            .unwrap_or_else(|| panic!("missing pending rec3"));
        bridge.cleanup_pending(&rt);
        let after = rt
            .orch
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        let rec3_after = after
            .iter()
            .find(|r| r.id == rec3.id)
            .unwrap_or_else(|| panic!("missing rec3 after cleanup"));
        assert_eq!(rec3_after.status, "denied");
        let res3 = fs::read_to_string(bridge.dir().join("res-3.json"))
            .unwrap_or_else(|e| panic!("read res-3: {e}"));
        assert!(res3.contains("\"deny\""), "unexpected res-3: {res3}");

        let _ = fs::remove_dir_all(&base);
    }
}
