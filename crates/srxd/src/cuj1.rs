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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Internal default model id. `srxd` uses it when a chat gives no explicit
/// model. No real engine serves a model by this name, so the live turn
/// resolves it to a model the local engine actually lists.
pub(crate) const LOCAL_DEFAULT_MODEL_ID: &str = "sharbh-local-default";

/// Longest a live turn may make no progress before `srxd` stops it. A turn makes
/// progress on any model byte or an open approval. This
/// matches the agent-side first-byte bound, so a slow local model that loads
/// from disk or runs a long prefill is not stopped. The value is a safe upper
/// bound for a silent model, owned by the maintainers.
const CUJ1_TURN_SILENCE_BUDGET: Duration = Duration::from_secs(600);
/// Grace after a cooperative stop request before `srxd` hard-kills the worker.
const CUJ1_TURN_CANCEL_GRACE: Duration = Duration::from_secs(10);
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
    /// The model that answered when the turn resolved the internal default to a
    /// real local model. `None` when the session model was used unchanged.
    pub resolved_model: Option<String>,
    /// Steer texts the agent folded into this turn (#2125), in arrival order.
    /// The caller records each as a user node and marks its inbox entry
    /// delivered. Empty for a turn that folded no steer.
    pub steers_ingested: Vec<String>,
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
    disposable: bool,
}

impl SecondaryWorktreeGuard {
    fn keep_until_verified(repo_root: PathBuf, worktree_path: PathBuf) -> Self {
        Self {
            repo_root,
            worktree_path,
            disposable: false,
        }
    }

    fn mark_disposable(&mut self) {
        self.disposable = true;
    }

    fn remove_now(repo_root: &Path, worktree_path: &Path) {
        let wt_str = worktree_path.to_string_lossy().into_owned();
        let _ = git_output(repo_root, &["worktree", "remove", "--force", &wt_str]);
        let _ = srx_sys::remove_dir_all_nofollow(worktree_path, "secondary worktree");
    }
}

impl Drop for SecondaryWorktreeGuard {
    fn drop(&mut self) {
        if self.disposable {
            Self::remove_now(&self.repo_root, &self.worktree_path);
        }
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

fn emit_cuj1_chat_kind(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    kind: srx_proto::ChatStreamEventKind,
) {
    let ev = srx_proto::ChatStreamEvent {
        seq: 0,
        session_id: session_id.to_owned(),
        turn_id: turn_id.to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind,
    };
    if let Ok(json) = serde_json::to_string(&ev) {
        let _ = runtime.publish_daemon_event("chat", json);
    }
}

fn emit_cuj1_text_delta(runtime: &DaemonRuntime, session_id: &str, turn_id: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    emit_cuj1_chat_kind(
        runtime,
        session_id,
        turn_id,
        srx_proto::ChatStreamEventKind::TextDelta {
            text: text.to_owned(),
        },
    );
}

fn emit_cuj1_approval_required(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    approval_id: &str,
    summary: &str,
) {
    emit_cuj1_chat_kind(
        runtime,
        session_id,
        turn_id,
        srx_proto::ChatStreamEventKind::ApprovalRequired {
            approval_id: approval_id.to_owned(),
            summary: summary.to_owned(),
        },
    );
}

const MAX_CUJ1_TOOL_ID_CHARS: usize = 64;
const MAX_CUJ1_TOOL_NAME_CHARS: usize = 64;
const MAX_CUJ1_TOOL_PREVIEW_CHARS: usize = 240;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind")]
enum Cuj1ToolEventWire {
    #[serde(rename = "tool_start")]
    Start {
        #[serde(default)]
        #[allow(dead_code)]
        turn: u32,
        call_id: String,
        name: String,
        #[serde(default)]
        args_preview: String,
    },
    #[serde(rename = "tool_done")]
    Done {
        #[serde(default)]
        #[allow(dead_code)]
        turn: u32,
        call_id: String,
        #[allow(dead_code)]
        name: String,
        ok: bool,
        #[serde(default)]
        summary: String,
    },
    #[serde(rename = "tool_denied")]
    Denied {
        #[serde(default)]
        #[allow(dead_code)]
        turn: u32,
        call_id: String,
        #[allow(dead_code)]
        name: String,
        #[serde(default)]
        reason: String,
    },
}

fn sanitize_cuj1_event_text(raw: &str, max_chars: usize) -> String {
    let (redacted, _) = srx_policy::LinearSecretMatcher::new().redact(raw);
    let mut cleaned = String::with_capacity(redacted.len());
    let mut prev_space = false;
    for c in redacted.chars() {
        if srx_proto::is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t' | ' ') {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        cleaned.push(c);
        prev_space = false;
    }
    let trimmed = cleaned.trim_end();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    if max_chars <= 3 {
        return trimmed.chars().take(max_chars).collect();
    }
    let mut out: String = trimmed.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn publish_tool_events(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    events_path: &Path,
    shown: &mut usize,
) {
    let Some(text) = srx_sys::read_regular_file_capped(events_path, 4 * 1024 * 1024, "cuj1-events")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return;
    };
    if text.len() <= *shown || !text.is_char_boundary(*shown) {
        return;
    }
    let Some(rel_end) = text[*shown..].rfind('\n') else {
        return;
    };
    let end = *shown + rel_end + 1;
    let slice = &text[*shown..end];
    *shown = end;
    for line in slice.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Cuj1ToolEventWire>(trimmed) else {
            continue;
        };
        match ev {
            Cuj1ToolEventWire::Start {
                call_id,
                name,
                args_preview,
                ..
            } => {
                let call_id = sanitize_cuj1_event_text(&call_id, MAX_CUJ1_TOOL_ID_CHARS);
                let name = sanitize_cuj1_event_text(&name, MAX_CUJ1_TOOL_NAME_CHARS);
                let args_preview =
                    sanitize_cuj1_event_text(&args_preview, MAX_CUJ1_TOOL_PREVIEW_CHARS);
                emit_cuj1_chat_kind(
                    runtime,
                    session_id,
                    turn_id,
                    srx_proto::ChatStreamEventKind::ToolCallStart {
                        call_id,
                        name,
                        args_preview,
                    },
                );
            }
            Cuj1ToolEventWire::Done {
                call_id,
                ok,
                summary,
                ..
            } => {
                let call_id = sanitize_cuj1_event_text(&call_id, MAX_CUJ1_TOOL_ID_CHARS);
                let summary = sanitize_cuj1_event_text(&summary, MAX_CUJ1_TOOL_PREVIEW_CHARS);
                if !summary.is_empty() {
                    let total_bytes = summary.len() as u64;
                    emit_cuj1_chat_kind(
                        runtime,
                        session_id,
                        turn_id,
                        srx_proto::ChatStreamEventKind::ToolCallOutput {
                            call_id: call_id.clone(),
                            inline_output: Some(summary),
                            cas_digest: None,
                            total_bytes,
                        },
                    );
                }
                emit_cuj1_chat_kind(
                    runtime,
                    session_id,
                    turn_id,
                    srx_proto::ChatStreamEventKind::ToolCallDone { call_id, ok },
                );
            }
            Cuj1ToolEventWire::Denied {
                call_id, reason, ..
            } => {
                let call_id = sanitize_cuj1_event_text(&call_id, MAX_CUJ1_TOOL_ID_CHARS);
                let reason = sanitize_cuj1_event_text(&reason, MAX_CUJ1_TOOL_PREVIEW_CHARS);
                let body = if reason.is_empty() {
                    "denied by policy".to_owned()
                } else {
                    format!("denied: {reason}")
                };
                let total_bytes = body.len() as u64;
                emit_cuj1_chat_kind(
                    runtime,
                    session_id,
                    turn_id,
                    srx_proto::ChatStreamEventKind::ToolCallOutput {
                        call_id: call_id.clone(),
                        inline_output: Some(body),
                        cas_digest: None,
                        total_bytes,
                    },
                );
                emit_cuj1_chat_kind(
                    runtime,
                    session_id,
                    turn_id,
                    srx_proto::ChatStreamEventKind::ToolCallDone { call_id, ok: false },
                );
            }
        }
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
        const ALLOW_FOR_SESSION_APPROVAL_NOTE: &str = "allow_for_session";
        if let Some((seq, approval_id)) = self.in_flight.clone() {
            let Ok(row) = runtime.orch.approval_status_and_note(&approval_id) else {
                return;
            };
            match row {
                Some((status, _)) if status == "pending" => {}
                Some((status, note)) if status == "allowed" => {
                    let decision = if note.as_deref() == Some(ALLOW_FOR_SESSION_APPROVAL_NOTE) {
                        "allow_for_session"
                    } else {
                        "allow_once"
                    };
                    self.write_decision(seq, decision);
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

/// Returns each steer text the agent folded into the turn (#2125), in arrival
/// order. The agent emits a `SteerIngested` event for each; the event is already
/// on the run stream, so this adds no wire field.
fn steers_from_events(events: &[serde_json::Value]) -> Vec<String> {
    events
        .iter()
        .filter_map(|ev| {
            ev.get("SteerIngested")
                .and_then(|s| s.get("text"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect()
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

/// Reports whether the agent compacted the chat during the turn and the pass
/// shrank the transcript. The agent emits a `CompactionTriggered` event for each
/// pass; a pass counts only when `tokens_after` is below `tokens_before`. The
/// event is already on the run stream, so this adds no wire field.
fn chat_was_compacted(events: &[serde_json::Value]) -> bool {
    events.iter().any(|ev| {
        ev.get("CompactionTriggered")
            .map(|c| {
                let before = c
                    .get("tokens_before")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let after = c
                    .get("tokens_after")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(before);
                after < before
            })
            .unwrap_or(false)
    })
}

/// Reports whether read-only mode refused a tool call during the turn.
/// The read-only policy deny carries the reason `inv-9-plan-explore-readonly`.
/// The event is already on the run stream, so this adds no wire field.
fn events_have_readonly_denial(events: &[serde_json::Value]) -> bool {
    events.iter().any(|ev| {
        ev.get("ToolDenied")
            .and_then(|d| d.get("reason"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| r.contains("inv-9-plan-explore-readonly"))
    })
}

/// Names the read-only mode and the Build-mode switch for an empty refused turn.
fn readonly_refusal_message(agent_mode: &str) -> String {
    let mode = if agent_mode.trim().eq_ignore_ascii_case("explore") {
        "Explore"
    } else {
        "Plan"
    };
    format!(
        "{mode} mode is read-only. The agent tried something that this mode does not allow, \
         and it gave no answer. To allow it, run the turn again in Build mode."
    )
}

/// Builds the user message for a turn that finished with empty text. A read-only
/// turn with a refused tool call names the mode and the Build-mode switch, so the
/// user learns the cause. Any other empty turn keeps the generic line.
fn empty_turn_summary(agent_mode: &str, events: &[serde_json::Value]) -> String {
    if is_read_only_agent_mode(agent_mode) && events_have_readonly_denial(events) {
        readonly_refusal_message(agent_mode)
    } else {
        "The agent turn finished with empty text.".to_owned()
    }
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

/// User-facing note for a chat that no longer fits the model context window,
/// even after automatic compaction. A fixed string, so no server body leaks.
const CONTEXT_FULL_NOTE: &str = "The chat is longer than the model accepts, even after compaction. Start a new chat, then retry.";

/// Maps a model-transport halt reason to a short, safe operator message, or
/// `None` for a halt that is not a model-call failure (a turn cap, a stall, or a
/// cancel). It matches only the fixed `LlmError` phrase at the start of the
/// detail, never free server text, so a hostile body cannot force a wrong
/// reason. It adds only a fixed message and the status code; it never copies the
/// detail, which can hold a server body, an address, or a key.
fn model_failure_note(reason: &str) -> Option<String> {
    // A context-overflow halt: the chat no longer fits the model window, even
    // after compaction. The anti-spiral breaker raises `CompactionSpiral`, and
    // exhausted overflow retries raise a `TransportError` whose detail starts with
    // `overflow retries exhausted`. Both must read as a clear model error, not a
    // silent empty turn, so the caller writes the `model-error` flag (exit 1).
    if reason.starts_with("CompactionSpiral") {
        return Some(CONTEXT_FULL_NOTE.to_owned());
    }
    let detail = transport_detail(reason)?;
    if detail.starts_with("overflow retries exhausted") {
        return Some(CONTEXT_FULL_NOTE.to_owned());
    }
    if let Some(status) = status_after(detail, "permission denied with HTTP ") {
        if status == 403 {
            // The server knows the key but denies access, as `403_forbidden` in the pool logic.
            return Some(
                "The model refused access (HTTP 403). Check the account access to this model, then retry."
                    .to_owned(),
            );
        }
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
        if status == 400 {
            // Name the usual causes. The body of the server is not shown.
            return Some(
                "The model rejected the request (HTTP 400). Shorten the input or check the model name."
                    .to_owned(),
            );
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

/// Maps a non-transport limit halt reason to a short note for the user.
///
/// A step, round, repeat, spend, or breaker limit stops the turn, and the agent
/// returns that halt with an empty final text. Without a note the turn reads as
/// an empty success with exit 0. The note names the limit and the next step. It
/// copies no detail from the reason, so no untrusted text reaches the user.
fn halt_limit_note(reason: &str) -> Option<String> {
    if let Some(rest) = reason.strip_prefix("reached max_turns (") {
        let steps = rest.strip_suffix(')').unwrap_or(rest);
        return Some(format!(
            "The turn stopped at the step limit ({steps} steps), so the task may be incomplete. Send another prompt to continue."
        ));
    }
    if reason.starts_with("LoopThrash") {
        return Some(
            "The turn stopped because the same tool error repeated, so the task may be incomplete. Change the request, then send it again."
                .to_owned(),
        );
    }
    if reason.starts_with("RoundCapExceeded") {
        return Some(
            "The turn stopped at the round limit. Send another prompt to continue the task."
                .to_owned(),
        );
    }
    if reason.starts_with("SpendCapExceeded") {
        return Some(
            "The turn stopped at the spend cap. Start a new task or raise the cap, then retry."
                .to_owned(),
        );
    }
    if reason.starts_with("BreakerTripped") {
        return Some(
            "The turn stopped because the safety breaker opened after repeated faults. Wait, then retry."
                .to_owned(),
        );
    }
    // The model reply was cut inside a tool call twice in one turn. The agent
    // retried once, then halted. This text copies the agent retry-then-fail
    // wording one-for-one, so the user reads the same sentence as before, once.
    if reason.starts_with("CutToolCall") {
        return Some(
            "The model reply was cut off in the middle of a tool call twice. The last step did not run. Try a smaller step."
                .to_owned(),
        );
    }
    // The model reply was one complete but unreadable tool call twice in one
    // turn. Same retry-then-fail path; the user reads the same sentence as before.
    if reason.starts_with("UnreadableToolCall") {
        return Some(
            "The model reply was a tool call that could not be read twice. The last step did not run. Send the call again as valid JSON."
                .to_owned(),
        );
    }
    None
}

struct Cuj1State {
    in_flight: BTreeSet<String>,
    steers: BTreeMap<String, Vec<String>>,
    /// Caches the model a session resolved for the internal default, keyed by
    /// session id and mapped to `(endpoint, model)`. It keeps one model per
    /// chat and limits the list query to once per session per endpoint.
    resolved_models: BTreeMap<String, (String, String)>,
}

fn state() -> &'static Mutex<Cuj1State> {
    static STATE: OnceLock<Mutex<Cuj1State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(Cuj1State {
            in_flight: BTreeSet::new(),
            steers: BTreeMap::new(),
            resolved_models: BTreeMap::new(),
        })
    })
}

fn cuj1_dir(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir.join("cuj1").join(session_id)
}

fn turn_paths(state_dir: &Path, session_id: &str, btw_nonce: Option<&str>) -> (PathBuf, PathBuf) {
    let session = cuj1_dir(state_dir, session_id);
    // The session owns the offline flag. Only turn controls use the temporary directory.
    let offline_flag = session.join("offline");
    let dir = if let Some(nonce) = btw_nonce {
        cuj1_dir(state_dir, &format!("{session_id}-btw-{nonce}"))
    } else {
        session
    };
    (dir, offline_flag)
}

pub(crate) fn write_regular_atomic(
    path: &Path,
    bytes: &[u8],
    label: &str,
) -> Result<(), DaemonError> {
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
    if env_flag_truthy("SRX_DISABLE_LOOPBACK_PROBE") {
        return None;
    }
    for port in [11434_u16, 8080, 1234, 8000] {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            return Some(("127.0.0.1".to_owned(), port, "openai".to_owned()));
        }
    }
    None
}

fn is_explicit_cloud_model_id(model_id: &str) -> bool {
    let trimmed = model_id.trim();
    if trimmed.is_empty() || trimmed == LOCAL_DEFAULT_MODEL_ID || trimmed == "local-default" {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        infer_provider_from_model_id(trimmed),
        Some("anthropic" | "openai" | "gemini" | "huggingface")
    ) || lower.starts_with("openrouter/")
}

fn should_try_cloud_before_saved_local(
    offline_mode: bool,
    state_dir: &Path,
    model_id: &str,
) -> bool {
    !offline_mode && (is_explicit_cloud_model_id(model_id) || saved_mode_is_cloud(state_dir))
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

fn saved_mode_is_cloud(state_dir: &Path) -> bool {
    let path = state_dir.join("onboarding-mode.toml");
    let Ok(body) = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "onboarding mode") else {
        return false;
    };
    body.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "mode = \"cloud\"" || trimmed == "mode=\"cloud\""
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProviderRouteSpec {
    provider: &'static str,
    slot: &'static str,
    host: &'static str,
    base: &'static str,
    path_prefix: &'static str,
    request_path: &'static str,
    protocol: &'static str,
}

struct VaultCredential {
    source: CredentialSource,
    account_id: Option<[u8; 16]>,
    provider: &'static str,
    upstream_host: &'static str,
    upstream_base: &'static str,
    path_prefix: &'static str,
    request_path: &'static str,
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

fn provider_route(env_key: &str) -> Option<ProviderRouteSpec> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    if keys.first().copied() == Some(env_key) {
        return Some(ProviderRouteSpec {
            provider: "openai",
            slot: "keychain://sharbh/openai",
            host: "api.openai.com",
            base: "https://api.openai.com",
            path_prefix: "/v1/",
            request_path: "/v1/chat/completions",
            protocol: "openai",
        });
    }
    if keys.get(1).copied() == Some(env_key) {
        return Some(ProviderRouteSpec {
            provider: "anthropic",
            slot: "keychain://sharbh/anthropic",
            host: "api.anthropic.com",
            base: "https://api.anthropic.com",
            path_prefix: "/v1/",
            request_path: "/v1/messages",
            protocol: "anthropic",
        });
    }
    if keys.get(2).copied() == Some(env_key) || keys.get(3).copied() == Some(env_key) {
        return Some(ProviderRouteSpec {
            provider: "gemini",
            slot: "keychain://sharbh/gemini",
            host: "generativelanguage.googleapis.com",
            base: "https://generativelanguage.googleapis.com",
            path_prefix: "/v1beta/openai/",
            request_path: "/v1beta/openai/chat/completions",
            protocol: "openai",
        });
    }
    if keys.get(4).copied() == Some(env_key) {
        return Some(ProviderRouteSpec {
            provider: "openrouter",
            slot: "keychain://sharbh/openrouter",
            host: "openrouter.ai",
            base: "https://openrouter.ai",
            path_prefix: "/api/v1/",
            request_path: "/api/v1/chat/completions",
            protocol: "openai",
        });
    }
    if keys.get(5).copied() == Some(env_key) || keys.get(6).copied() == Some(env_key) {
        return Some(ProviderRouteSpec {
            provider: "huggingface",
            slot: "keychain://sharbh/huggingface",
            host: "router.huggingface.co",
            base: "https://router.huggingface.co",
            path_prefix: "/v1/",
            request_path: "/v1/chat/completions",
            protocol: "openai",
        });
    }
    None
}

fn credential_from_secret(env_key: &str, secret: String) -> Option<VaultCredential> {
    let spec = provider_route(env_key)?;
    if secret.is_empty() || secret.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    Some(VaultCredential {
        source: CredentialSource::VaultSecret {
            slot: spec.slot,
            secret: zeroize::Zeroizing::new(secret),
        },
        account_id: None,
        provider: spec.provider,
        upstream_host: spec.host,
        upstream_base: spec.base,
        path_prefix: spec.path_prefix,
        request_path: spec.request_path,
        protocol: spec.protocol,
    })
}

fn infer_provider_from_model_id(model_id: &str) -> Option<&'static str> {
    let m = model_id.trim().to_ascii_lowercase();
    if m.starts_with("anthropic/") || m.starts_with("claude") {
        Some("anthropic")
    } else if m.starts_with("openai/")
        || m.starts_with("gpt-")
        || m.starts_with("gpt4")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
        || m.starts_with("chatgpt")
        || m.starts_with("codex")
    {
        Some("openai")
    } else if m.starts_with("gemini/") || m.starts_with("google/") || m.starts_with("gemini-") {
        Some("gemini")
    } else if m.starts_with("openrouter/") {
        Some("openrouter")
    } else if m.starts_with("huggingface/")
        || m.starts_with("hf/")
        || [
            ":together",
            ":fireworks",
            ":cerebras",
            ":novita",
            ":sambanova",
            ":hyperbolic",
        ]
        .iter()
        .any(|suffix| m.ends_with(suffix))
    {
        Some("huggingface")
    } else if m.contains('/') {
        Some("openrouter")
    } else {
        None
    }
}

fn resolve_cloud_model_for_provider(provider: &str, model_id: &str) -> (String, Option<String>) {
    let trimmed = model_id.trim();
    if trimmed.is_empty() || trimmed == LOCAL_DEFAULT_MODEL_ID || trimmed == "local-default" {
        let chosen = match provider {
            "anthropic" => "claude-sonnet-4-5",
            "openai" => "gpt-4.1",
            "gemini" => "gemini-2.5-flash",
            "openrouter" => "anthropic/claude-sonnet-4.5",
            "huggingface" => "Qwen/Qwen2.5-Coder-32B-Instruct:together",
            _ => return (model_id.to_owned(), None),
        };
        return (chosen.to_owned(), Some(chosen.to_owned()));
    }
    let prefixes: &[&str] = match provider {
        "anthropic" => &["anthropic/"],
        "openai" => &["openai/"],
        "gemini" => &["gemini/", "google/"],
        "openrouter" => &["openrouter/"],
        "huggingface" => &["huggingface/", "hf/"],
        _ => &[],
    };
    for prefix in prefixes {
        if trimmed.len() > prefix.len()
            && trimmed
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && let Some(rest) = trimmed.get(prefix.len()..)
        {
            let stripped = rest.trim();
            if !stripped.is_empty() {
                return (stripped.to_owned(), Some(stripped.to_owned()));
            }
        }
    }
    (model_id.to_owned(), None)
}

fn read_vault_credential_for_model(state_dir: &Path, model_id: &str) -> Option<VaultCredential> {
    let vault = state_dir.join("byok");
    let vault_meta = fs::symlink_metadata(&vault).ok()?;
    if vault_meta.file_type().is_symlink() || !vault_meta.is_dir() {
        return None;
    }
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    let mut ordered: Vec<&str> = Vec::with_capacity(keys.len());
    let mut push_unique = |idx: usize| {
        if let Some(k) = keys.get(idx).copied()
            && !ordered.contains(&k)
        {
            ordered.push(k);
        }
    };
    match infer_provider_from_model_id(model_id) {
        Some("openai") => push_unique(0),
        Some("anthropic") => push_unique(1),
        Some("gemini") => {
            push_unique(2);
            push_unique(3);
        }
        Some("openrouter") => push_unique(4),
        Some("huggingface") => {
            push_unique(5);
            push_unique(6);
        }
        _ => {}
    }
    for idx in [1, 0, 2, 3, 4, 5, 6] {
        push_unique(idx);
    }
    for env_key in ordered {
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

#[cfg(test)]
fn read_vault_credential(state_dir: &Path) -> Option<VaultCredential> {
    read_vault_credential_for_model(state_dir, "")
}

fn provider_env_for_name(provider: &str) -> Option<&'static str> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    match provider {
        "openai" => keys.first().copied(),
        "anthropic" => keys.get(1).copied(),
        "gemini" | "google" => keys.get(2).copied(),
        "openrouter" => keys.get(4).copied(),
        "huggingface" | "hf" => keys.get(5).copied(),
        _ => None,
    }
}

fn keychain_credential_from_ref(env_key: &str, auth_kind: &str) -> Option<VaultCredential> {
    let spec = provider_route(env_key)?;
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
        account_id: None,
        provider: spec.provider,
        upstream_host: spec.host,
        upstream_base: spec.base,
        path_prefix: spec.path_prefix,
        request_path: spec.request_path,
        protocol: spec.protocol,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CloudFaultOutcome {
    status: &'static str,
    reason_code: &'static str,
    cooldown_ms: Option<u64>,
}

/// Classifies only trusted fixed `LlmError` transport prefixes into durable pool faults.
fn classify_cuj1_cloud_fault(reason: &str) -> Option<CloudFaultOutcome> {
    let detail = transport_detail(reason)?;
    if let Some(rest) = detail.strip_prefix("rate limited with retry delay ") {
        let parsed = rest
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u64>()
            .ok()
            .filter(|&ms| ms > 0);
        let delay_ms = parsed.unwrap_or(60_000).clamp(5_000, 86_400_000);
        return Some(CloudFaultOutcome {
            status: "cooldown",
            reason_code: "429_rate_limit",
            cooldown_ms: Some(delay_ms),
        });
    }
    if let Some(status) = status_after(detail, "permission denied with HTTP ") {
        return match status {
            401 => Some(CloudFaultOutcome {
                status: "auth_expired",
                reason_code: "401_unauthorized",
                cooldown_ms: None,
            }),
            403 => Some(CloudFaultOutcome {
                status: "quarantined",
                reason_code: "403_forbidden",
                cooldown_ms: None,
            }),
            _ => None,
        };
    }
    if detail == "billing cap reached" {
        return Some(CloudFaultOutcome {
            status: "quarantined",
            reason_code: "402_billing_cap",
            cooldown_ms: None,
        });
    }
    None
}

fn record_cuj1_cloud_fault(
    runtime: &DaemonRuntime,
    account_id: [u8; 16],
    halt_reason: &str,
) -> bool {
    let Some(fault) = classify_cuj1_cloud_fault(halt_reason) else {
        return false;
    };
    let now_ns = SystemClock.now_ns();
    let cooldown_until_ns = fault.cooldown_ms.map(|ms| {
        now_ns.saturating_add(
            i64::try_from(ms)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000_000),
        )
    });
    let Ok(db) = runtime.kernel_db.lock() else {
        return false;
    };
    match db.record_llm_account_fault(
        account_id,
        fault.status,
        fault.reason_code,
        cooldown_until_ns,
        now_ns,
    ) {
        Ok(true) => {
            let rev = runtime.quota_revision.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = db.stamp_llm_account_pool_epoch(account_id, rev, now_ns);
            drop(db);
            runtime.publish_quota_revision(rev);
            true
        }
        _ => false,
    }
}

fn record_cuj1_cloud_success(runtime: &DaemonRuntime, account_id: [u8; 16]) -> bool {
    let now_ns = SystemClock.now_ns();
    let Ok(db) = runtime.kernel_db.lock() else {
        return false;
    };
    match db.clear_llm_account_faults_if_dirty(account_id, now_ns) {
        Ok(true) => {
            let rev = runtime.quota_revision.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = db.stamp_llm_account_pool_epoch(account_id, rev, now_ns);
            drop(db);
            runtime.publish_quota_revision(rev);
            true
        }
        _ => false,
    }
}

fn read_keyring_credential_for_turn(
    runtime: &DaemonRuntime,
    session_id: &str,
    model_id: &str,
    consume_one_shot: bool,
) -> Option<VaultCredential> {
    let hydrated = runtime.handle_llm_pool_hydrate().ok()?;
    let now_ns = SystemClock.now_ns();
    let usable: Vec<srx_proto::LlmPoolHydrateAccountDto> = hydrated
        .accounts
        .into_iter()
        .filter(|a| {
            let Some(env_key) = provider_env_for_name(&a.provider) else {
                return false;
            };
            keychain_credential_from_ref(env_key, &a.auth_kind).is_some()
        })
        .collect();
    if let Some((ov_prov, ov_fp)) =
        runtime.resolve_session_account_override(session_id, consume_one_shot)
        && let Some(pinned) = usable.iter().find(|a| {
            a.provider.eq_ignore_ascii_case(&ov_prov)
                && a.account_fp == ov_fp
                && matches!(
                    srx_proto::effective_pool_account_status_raw(
                        &a.status,
                        a.cooldown_until_ns,
                        now_ns,
                    ),
                    "healthy" | "active"
                )
        })
        && let Some(env_key) = provider_env_for_name(&pinned.provider)
        && let Some(mut cred) = keychain_credential_from_ref(env_key, &pinned.auth_kind)
    {
        cred.account_id = Some(pinned.account_id);
        return Some(cred);
    }

    let healthy: Vec<srx_proto::LlmPoolHydrateAccountDto> = usable
        .into_iter()
        .filter(|a| {
            matches!(
                srx_proto::effective_pool_account_status_raw(
                    &a.status,
                    a.cooldown_until_ns,
                    now_ns,
                ),
                "healthy" | "active"
            )
        })
        .collect();
    if healthy.is_empty() {
        return None;
    }

    if let Some(pref) = infer_provider_from_model_id(model_id) {
        let preferred: Vec<srx_proto::LlmPoolHydrateAccountDto> = healthy
            .iter()
            .filter(|a| a.provider.eq_ignore_ascii_case(pref))
            .cloned()
            .collect();
        if let Some(picked) =
            DaemonRuntime::select_active_pool_account(&preferred, &hydrated.quotas, now_ns)
            && let Some(env_key) = provider_env_for_name(&picked.provider)
            && let Some(mut cred) = keychain_credential_from_ref(env_key, &picked.auth_kind)
        {
            cred.account_id = Some(picked.account_id);
            return Some(cred);
        }
    }

    let picked = DaemonRuntime::select_active_pool_account(&healthy, &hydrated.quotas, now_ns)?;
    let env_key = provider_env_for_name(&picked.provider)?;
    let mut cred = keychain_credential_from_ref(env_key, &picked.auth_kind)?;
    cred.account_id = Some(picked.account_id);
    Some(cred)
}

fn read_cloud_credential_for_turn(
    runtime: &DaemonRuntime,
    session_id: &str,
    model_id: &str,
    consume_one_shot: bool,
) -> Option<VaultCredential> {
    if runtime.peek_session_account_override(session_id).is_some() {
        return read_keyring_credential_for_turn(runtime, session_id, model_id, consume_one_shot)
            .or_else(|| read_vault_credential_for_model(&runtime.config.state_dir, model_id));
    }
    read_vault_credential_for_model(&runtime.config.state_dir, model_id).or_else(|| {
        read_keyring_credential_for_turn(runtime, session_id, model_id, consume_one_shot)
    })
}

struct CloudProxyGuard {
    child: Child,
    port: u16,
    provider: String,
    upstream_host: String,
    request_path: String,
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
            path_prefix: cred.path_prefix.to_owned(),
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
        provider: cred.provider.to_owned(),
        upstream_host: cred.upstream_host.to_owned(),
        request_path: cred.request_path.to_owned(),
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

/// Like `git_output` but returns the raw stdout bytes, so a diff with non-UTF-8
/// content stays intact. `None` means the git command failed, which the caller
/// treats as a turn error.
fn git_output_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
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
    Some(out.stdout)
}

/// File identity of one turn-worktree path that already differs from `HEAD` right
/// after the copy-on-write seed, captured before the agent runs.
///
/// The seed keeps the user's real working-tree bytes. For a Git LFS file that is
/// the smudged object, while `read-tree HEAD` leaves the index at the committed
/// pointer, so the filter-less turn `git` reports a difference the agent did not
/// make. The finalize step compares this snapshot against the worktree after the
/// turn and leaves out every path the agent did not change, so a normal edit
/// never carries a file the agent did not touch and the large seed bytes never
/// enter the shared object store.
///
/// The snapshot keeps the file type, the executable mode bit that Git tracks, a
/// content hash, and cheap `stat` fields. The `stat` fields let the finalize step
/// skip a re-hash of a file the agent did not rewrite.
#[derive(Clone, Debug)]
struct SeedSnap {
    kind: SeedKind,
    exec: bool,
    len: u64,
    mtime: Option<(i64, i64)>,
    ctime: Option<(i64, i64)>,
    ino: u64,
    hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SeedKind {
    File,
    Symlink,
    Other,
    Missing,
}

#[cfg(unix)]
fn mode_is_exec(md: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode() & 0o111 != 0
}
#[cfg(not(unix))]
fn mode_is_exec(_md: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn inode_of(md: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.ino()
}
#[cfg(not(unix))]
fn inode_of(_md: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn ctime_pair(md: &fs::Metadata) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    Some((md.ctime(), md.ctime_nsec()))
}
#[cfg(not(unix))]
fn ctime_pair(_md: &fs::Metadata) -> Option<(i64, i64)> {
    None
}

fn mtime_pair(md: &fs::Metadata) -> Option<(i64, i64)> {
    let since = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((since.as_secs() as i64, i64::from(since.subsec_nanos())))
}

#[cfg(unix)]
fn link_hash(abs: &Path) -> Option<[u8; 32]> {
    use std::os::unix::ffi::OsStrExt;
    let target = fs::read_link(abs).ok()?;
    Some(*blake3::hash(target.as_os_str().as_bytes()).as_bytes())
}
#[cfg(not(unix))]
fn link_hash(abs: &Path) -> Option<[u8; 32]> {
    let target = fs::read_link(abs).ok()?;
    Some(*blake3::hash(target.to_string_lossy().as_bytes()).as_bytes())
}

/// Hashes a regular file in bounded chunks, so a multi-gigabyte Git LFS object
/// never loads whole into memory.
fn file_hash(abs: &Path) -> Option<[u8; 32]> {
    use std::io::Read;
    let mut reader = BufReader::new(srx_sys::open_regular_read_nofollow(abs).ok()?);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65_536];
    loop {
        let read = reader.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(*hasher.finalize().as_bytes())
}

/// Captures the identity of `abs` for the seed baseline. A hash of `0` marks a
/// type Git does not track; `Missing` marks an absent path.
fn seed_snapshot(abs: &Path) -> SeedSnap {
    let Ok(md) = fs::symlink_metadata(abs) else {
        return SeedSnap {
            kind: SeedKind::Missing,
            exec: false,
            len: 0,
            mtime: None,
            ctime: None,
            ino: 0,
            hash: [0u8; 32],
        };
    };
    let file_type = md.file_type();
    let (kind, exec, hash) = if file_type.is_symlink() {
        (
            SeedKind::Symlink,
            false,
            link_hash(abs).unwrap_or([0u8; 32]),
        )
    } else if file_type.is_file() {
        (
            SeedKind::File,
            mode_is_exec(&md),
            file_hash(abs).unwrap_or([0u8; 32]),
        )
    } else {
        (SeedKind::Other, false, [0u8; 32])
    };
    SeedSnap {
        kind,
        exec,
        len: md.len(),
        mtime: mtime_pair(&md),
        ctime: ctime_pair(&md),
        ino: inode_of(&md),
        hash,
    }
}

/// Reports whether `abs` still holds its seed-baseline identity, so the finalize
/// step can leave it out of the patch. The agent is the author of any change of
/// type, mode, size, or content, and of a deletion; such a path is kept.
///
/// It compares the file type, the executable mode bit, and the size first. If
/// those match it trusts an unchanged `inode`, `mtime`, and `ctime` as proof the
/// file was not rewritten. Only when a timestamp moved does it read the bytes and
/// compare the content hash, so a same-size edit is never left out and a bare
/// timestamp touch is not kept.
fn seed_unchanged(abs: &Path, base: &SeedSnap) -> bool {
    let Ok(md) = fs::symlink_metadata(abs) else {
        return false;
    };
    let file_type = md.file_type();
    let kind = if file_type.is_symlink() {
        SeedKind::Symlink
    } else if file_type.is_file() {
        SeedKind::File
    } else {
        SeedKind::Other
    };
    if kind != base.kind {
        return false;
    }
    let exec = kind == SeedKind::File && mode_is_exec(&md);
    if exec != base.exec || md.len() != base.len {
        return false;
    }
    let mtime = mtime_pair(&md);
    let ctime = ctime_pair(&md);
    if base.mtime.is_some()
        && mtime == base.mtime
        && ctime == base.ctime
        && inode_of(&md) == base.ino
    {
        return true;
    }
    let now = match kind {
        SeedKind::Symlink => link_hash(abs),
        SeedKind::File => file_hash(abs),
        _ => return false,
    };
    now == Some(base.hash)
}

/// Lists every turn-worktree path that differs from `HEAD`, tracked or not. This
/// is the set `git add -A` would stage: modified and deleted tracked files, plus
/// untracked files that are not ignored. The paths come from `-z` output, which
/// Git emits literally, without quoting. Return `None` if either list fails.
fn seed_diff_paths(run_root: &Path) -> Option<Vec<String>> {
    let tracked = git_output(run_root, &["diff", "HEAD", "--name-only", "-z"])?;
    let mut set: BTreeSet<String> = tracked
        .split('\0')
        .filter(|rel| !rel.is_empty())
        .map(str::to_owned)
        .collect();
    let untracked = git_output(
        run_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;
    for rel in untracked.split('\0').filter(|rel| !rel.is_empty()) {
        set.insert(rel.to_owned());
    }
    Some(set.into_iter().collect())
}

/// Records the identity of every tracked file that already differs from `HEAD`
/// right after the copy-on-write seed, before the agent runs. See [`SeedSnap`].
///
/// The seed noise a clean or smudge filter creates is always a tracked file: Git
/// holds the committed pointer in the index while the worktree holds the real
/// bytes. So the baseline reads only the tracked difference, not the untracked
/// set, and a normal repository with no such difference pays one cheap `diff`.
/// It returns `None` when Git cannot list the worktree; an empty map means the
/// worktree matches `HEAD`.
fn turn_baseline(run_root: &Path) -> Option<BTreeMap<String, SeedSnap>> {
    let tracked = git_output(run_root, &["diff", "HEAD", "--name-only", "-z"])?;
    let mut map = BTreeMap::new();
    for rel in tracked.split('\0').filter(|rel| !rel.is_empty()) {
        let snap = seed_snapshot(&run_root.join(rel));
        map.insert(rel.to_owned(), snap);
    }
    Some(map)
}

/// Stages the turn worktree with the kept `paths`, read from stdin one per `NUL`,
/// matched literally. Stdin avoids the argument-length limit of a repository with
/// very many paths. NUL separates names. The global `--literal-pathspecs`
/// option disables glob and colon syntax. It returns `None` when the Git command
/// fails, such as a Git older than `2.25` without `--pathspec-from-file`.
fn git_stage_paths(run_root: &Path, paths: &[&str]) -> Option<()> {
    let mut input = Vec::new();
    for rel in paths {
        input.extend_from_slice(rel.as_bytes());
        input.push(0);
    }
    let mut child = Command::new("git")
        .arg("--literal-pathspecs")
        .args(["add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"])
        .current_dir(run_root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = child
        .stdin
        .take()
        .and_then(|mut pipe| pipe.write_all(&input).ok());
    let status = child.wait().ok()?;
    sent.filter(|()| status.success())
}

/// Stages the turn worktree and returns the patch to apply to the user workspace.
///
/// With a `baseline` it leaves out every path that already differed from `HEAD`
/// at the seed and that the agent left unchanged by type, mode, and content (see
/// [`seed_unchanged`]). So the patch never carries a file the agent did not touch
/// and Git never hashes those bytes into the shared object store. A path the
/// agent changed, deleted, or replaced still flows into the patch.
///
/// Once a path is excluded, a failed list or stage must stop the turn.
/// A retry with `git add -A` would put excluded files back into the patch.
fn turn_applied_diff(
    run_root: &Path,
    baseline: Option<&BTreeMap<String, SeedSnap>>,
) -> Option<Vec<u8>> {
    // The base of the turn diff, kept as one argument in one place.
    let base = "HEAD";
    // One place reads the diff as bytes, so a non-UTF-8 diff is not lost in
    // decoding. `None` means git failed, which the caller treats as a turn error,
    // not "no change".
    let diff_cached = |base: &str| {
        git_output_bytes(
            run_root,
            &[
                "diff",
                "--cached",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                base,
                "--",
            ],
        )
    };
    let historical = || {
        git_output(run_root, &["add", "-A"])?;
        diff_cached(base)
    };
    let Some(baseline) = baseline else {
        return historical();
    };
    if baseline.is_empty() {
        return historical();
    }
    let mut excluded: BTreeSet<&str> = BTreeSet::new();
    for (rel, snap) in baseline {
        if seed_unchanged(&run_root.join(rel), snap) {
            excluded.insert(rel.as_str());
        }
    }
    if excluded.is_empty() {
        return historical();
    }
    let current = seed_diff_paths(run_root)?;
    let keep: Vec<&str> = current
        .iter()
        .map(String::as_str)
        .filter(|rel| !excluded.contains(rel))
        .collect();
    if keep.is_empty() {
        return Some(Vec::new());
    }
    git_stage_paths(run_root, &keep)?;
    diff_cached(base)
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

/// Keep the selected folder as the scope. Do not extend a session to its parent.
fn turn_mode_for_workspace<'a>(workspace: &Path, requested: &'a str) -> (&'a str, bool) {
    if is_read_only_agent_mode(requested)
        || (workspace.join(".git").exists()
            && is_turn_git_worktree(workspace)
            && git_output(workspace, &["rev-parse", "--verify", "HEAD^{commit}"]).is_some())
    {
        (requested, false)
    } else {
        ("Explore", true)
    }
}

/// Planned chat-turn worktree. `srxd` creates it only after the agent asks.
struct LazyTurnPlan {
    slug: String,
    path: PathBuf,
    same_primary: bool,
    workspace: PathBuf,
}

/// Creates the isolated worktree for one chat turn.
fn create_cuj1_turn_worktree(
    runtime: &DaemonRuntime,
    plan: &LazyTurnPlan,
    session_id: &str,
) -> Result<Option<[u8; 16]>, String> {
    if plan.same_primary {
        runtime
            .orch
            .worktree_create(&WorktreeCreateReq {
                slug: plan.slug.clone(),
                branch: Some(format!("task/{}", plan.slug)),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: true,
            })
            .map_err(|e| e.to_string())?;
        let lease = acquire_lease(runtime, &plan.path.to_string_lossy());
        if let Ok(rec) = runtime
            .orch
            .worktree_list()
            .map(|rows| rows.into_iter().find(|row| row.slug == plan.slug))
            && let Some(rec) = rec
        {
            let _ = runtime.orch.set_worktree_owner(&rec.id, session_id);
            bind_worktree_isolation(runtime, &rec.id);
        }
        Ok(lease)
    } else {
        fs::create_dir_all(&runtime.orch.worktrees_dir).map_err(|e| e.to_string())?;
        let wt_str = plan.path.to_string_lossy().into_owned();
        if git_output(
            &plan.workspace,
            &["worktree", "add", "--detach", &wt_str, "HEAD"],
        )
        .is_none()
        {
            return Err("secondary turn worktree create failed".to_owned());
        }
        Ok(None)
    }
}

/// Handshake flags and result slots for one lazy chat-turn worktree.
struct LazyTurnPoll<'a> {
    need_flag: &'a Path,
    fail_flag: &'a Path,
    ready_flag: &'a Path,
    created: &'a AtomicBool,
    lease_slot: &'a Mutex<Option<[u8; 16]>>,
    baseline_slot: &'a Mutex<Option<BTreeMap<String, SeedSnap>>>,
}

/// Creates the planned turn worktree when the agent writes the need flag.
fn poll_lazy_turn_worktree(
    runtime: &DaemonRuntime,
    plan: &LazyTurnPlan,
    session_id: &str,
    poll: LazyTurnPoll<'_>,
) {
    if poll.created.load(Ordering::Relaxed) || !poll.need_flag.is_file() {
        return;
    }
    match create_cuj1_turn_worktree(runtime, plan, session_id) {
        Ok(lease) => {
            if let Ok(mut slot) = poll.lease_slot.lock() {
                *slot = lease;
            }
            if let Ok(mut slot) = poll.baseline_slot.lock() {
                *slot = turn_baseline(&plan.path);
            }
            // Publish ready only after checkout finishes. The agent must not
            // switch roots when Git has only created an empty directory.
            let _ = write_flag(poll.ready_flag, "1");
            poll.created.store(true, Ordering::Relaxed);
        }
        Err(_) => {
            let _ = write_flag(poll.fail_flag, "1");
            poll.created.store(true, Ordering::Relaxed);
        }
    }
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
        if !is_turn_worktree(&runtime.orch.worktrees_dir, &p) {
            continue;
        }
        // The lease row is already released above. Route the folder through the
        // one recovery function: it saves any unsaved edits of a crashed turn,
        // notes the chat, and says whether to remove the folder or keep it. A
        // turn worktree only ever comes from the primary workspace.
        if recover_before_reclaim(runtime, &p, None) == Reclaim::Remove {
            remove_turn_worktree(runtime, &p, None);
        }
    }
    reap_orphan_turn_worktrees(runtime);
    sweep_kept_markers(runtime);
}

/// Resets stale `"active"` turns left by a crashed `srxd`, appends an interruption note
/// for unanswered user prompts, denies orphaned approval requests, and expires dead
/// turn-bound approvals in `OrchestrationStore` (`#2222`, `#2221`).
pub fn recover_stale_turns_on_startup(runtime: &DaemonRuntime) -> usize {
    let cuj1_root = runtime.config.state_dir.join("cuj1");
    let mut recovered = 0usize;
    if let Ok(root_meta) = fs::symlink_metadata(&cuj1_root)
        && !root_meta.file_type().is_symlink()
        && root_meta.file_type().is_dir()
        && let Ok(entries) = fs::read_dir(&cuj1_root)
    {
        for entry in entries.flatten() {
            let sess_dir = entry.path();
            let Ok(meta) = fs::symlink_metadata(&sess_dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            let Some(session_id) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };

            let bucket_path = sess_dir.join("bucket");
            let was_active = read_utf8_capped(&bucket_path, MAX_CUJ1_SMALL_FILE_BYTES, "bucket")
                .ok()
                .as_deref()
                .map(str::trim)
                == Some("active");
            if was_active {
                let _ = write_flag(&bucket_path, "failed");
                let _ = write_flag(&sess_dir.join("cancel"), "1");
                if let Ok(parsed_uuid) = uuid::Uuid::parse_str(&session_id) {
                    let sid = *parsed_uuid.as_bytes();
                    let last_user_node = runtime
                        .kernel_db
                        .lock()
                        .ok()
                        .and_then(|db| db.get_chat_session(sid).ok().flatten().map(|_| db))
                        .and_then(|db| db.list_session_nodes(sid).ok())
                        .and_then(|nodes| nodes.into_iter().last());
                    if let Some(last) = last_user_node
                        && runtime.read_chat_cas(&last.payload_cas).role == "user"
                        && let Ok(note_cas) =
                            runtime.write_chat_cas(&crate::opencode::StoredNodePayload {
                                role: "assistant".to_owned(),
                                content:
                                    "Turn interrupted: srxd restarted before the turn finished."
                                        .to_owned(),
                                model_id: None,
                                reasoning: Some("srxd-startup-recovery".to_owned()),
                            })
                    {
                        let note_nid = *uuid::Uuid::now_v7().as_bytes();
                        let now_ns = SystemClock.now_ns();
                        if let Ok(db) = runtime.kernel_db.lock() {
                            let _ = db.append_session_node(
                                note_nid,
                                sid,
                                Some(last.node_id),
                                last.turn_index.saturating_add(1),
                                2,
                                last.tainted,
                                note_cas,
                                now_ns,
                            );
                        }
                    }
                }
                recovered = recovered.saturating_add(1);
            }

            let approvals_dir = sess_dir.join("approvals");
            if let Ok(ap_meta) = fs::symlink_metadata(&approvals_dir)
                && !ap_meta.file_type().is_symlink()
                && ap_meta.file_type().is_dir()
                && let Ok(ap_entries) = fs::read_dir(&approvals_dir)
            {
                for ap_entry in ap_entries.flatten() {
                    let ap_path = ap_entry.path();
                    let Ok(fmeta) = fs::symlink_metadata(&ap_path) else {
                        continue;
                    };
                    if !fmeta.file_type().is_file() {
                        continue;
                    }
                    let name = ap_entry.file_name();
                    let name = name.to_string_lossy();
                    let Some(seq_str) = name
                        .strip_prefix("req-")
                        .and_then(|s| s.strip_suffix(".json"))
                    else {
                        continue;
                    };
                    if seq_str.parse::<u64>().is_err() {
                        continue;
                    }
                    let res_path = approvals_dir.join(format!("res-{seq_str}.json"));
                    if !res_path.exists() {
                        let _ = write_regular_atomic(
                            &res_path,
                            br#"{"decision":"deny"}"#,
                            "cuj1-startup-approval-deny",
                        );
                    }
                }
            }
        }
    }
    let _ = runtime
        .orch
        .expire_stale_turn_approvals("srxd-startup", "expired: turn ended before daemon restart");
    recovered
}

/// Removes leftover `cuj1-<nonce>` directories that have no live lease.
fn reap_orphan_turn_worktrees(runtime: &DaemonRuntime) {
    let Some(leases) = runtime
        .kernel_db
        .lock()
        .ok()
        .and_then(|db| db.list_active_worktree_leases().ok())
    else {
        // A failed lookup cannot establish which worktrees are safe to reclaim.
        return;
    };
    let live: BTreeSet<String> = leases.into_iter().map(|row| row.worktree_path).collect();
    let Ok(entries) = fs::read_dir(&runtime.orch.worktrees_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_turn_worktree(&runtime.orch.worktrees_dir, &path) {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        if live.contains(&path_str) {
            continue;
        }
        // An orphan turn folder has no live lease. It may hold the unsaved edits
        // of a turn that never got a lease: a secondary workspace, or a crash
        // between the worktree create and the lease write. Route it through the
        // same recovery function, so these edits are saved or kept, not dropped.
        if recover_before_reclaim(runtime, &path, None) == Reclaim::Remove {
            remove_turn_worktree(runtime, &path, None);
        }
    }
}

/// Records a lease for a temporary chat-turn worktree, so that a later start can reap it.
///
/// Do not call this for a user worktree. A lease marks a directory that `srxd` can delete.
fn acquire_lease(runtime: &DaemonRuntime, worktree_path: &str) -> Option<[u8; 16]> {
    let mut lease_id = [0u8; 16];
    lease_id.copy_from_slice(uuid::Uuid::now_v7().as_bytes());
    if lease_id == [0u8; 16] {
        lease_id[0] = 1;
    }
    let now_ns = SystemClock.now_ns();
    let db = runtime.kernel_db.lock().ok()?;
    db.acquire_worktree_lease(lease_id, std::process::id(), 1, worktree_path, now_ns)
        .ok()
        .map(|()| lease_id)
}

/// Removes a finished chat-turn worktree: its Git registration, its branch, its
/// directory, its store row, and its lease. The caller runs this only after the
/// turn ended and when the worktree holds nothing unsaved. It touches only a
/// turn directory (the cuj1 prefix and a nonce) directly under the managed
/// worktrees directory. It never follows a symlink and never runs a global
/// prune. A failure does not fail the turn.
fn remove_turn_worktree(runtime: &DaemonRuntime, run_root: &Path, lease_id: Option<[u8; 16]>) {
    if !is_turn_worktree(&runtime.orch.worktrees_dir, run_root) {
        return;
    }
    unlink_turn_git_worktree(&runtime.config.workspace_root, run_root);
    if let Some(id) = lease_id
        && let Ok(db) = runtime.kernel_db.lock()
    {
        let _ = db.release_worktree_lease(id, SystemClock.now_ns());
    }
    let run_root_str = run_root.to_string_lossy();
    if let Ok(rows) = runtime.orch.worktree_list()
        && let Some(rec) = rows.into_iter().find(|rec| rec.path == run_root_str)
    {
        let _ = runtime.orch.worktree_forget(&rec.id);
    }
}

/// Unlinks one turn worktree from Git with a path-scoped command and deletes the
/// branch that the turn made. If Git keeps the directory, it removes it without
/// following a symlink. It refuses a path that is itself a symlink.
fn unlink_turn_git_worktree(repo_root: &Path, path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    let path_str = path.to_string_lossy().into_owned();
    let _ = git_output(repo_root, &["worktree", "unlock", "--", path_str.as_str()]);
    let _ = git_output(
        repo_root,
        &[
            "worktree",
            "remove",
            "--force",
            "--force",
            "--",
            path_str.as_str(),
        ],
    );
    if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
        let branch = format!("task/{name}");
        let _ = git_output(repo_root, &["branch", "-D", branch.as_str()]);
    }
    if path.exists() {
        let _ = srx_sys::remove_dir_all_nofollow(path, "turn-worktree-delete");
    }
}

/// Largest crash-recovery patch `srxd` writes before it removes a turn worktree.
/// A larger diff keeps the worktree instead, so the size cap never loses work.
const MAX_RECOVERED_PATCH_BYTES: usize = 64 * 1024 * 1024;
/// Git's canonical empty-tree object. It is the base when a turn worktree has no commit.
const EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Outcome of the crash-recovery check of one leaked turn worktree.
enum TurnRecovery {
    /// The worktree holds no change; the caller removes it as before.
    Clean,
    /// The edits were saved and verified; the caller removes the worktree.
    Saved {
        patch: PathBuf,
        session: Option<String>,
        /// Set when the patch changes a file that a normal turn may not change.
        protected: Option<String>,
    },
    /// The edits could not be saved safely; the caller keeps the worktree and
    /// tells the user, in the chat, where the folder is.
    Kept {
        reason: String,
        session: Option<String>,
    },
}

/// Reports whether `run_root` is a Git working tree whose top level is itself, not
/// a plain leftover folder nor a parent repository that only contains it.
fn is_turn_git_worktree(run_root: &Path) -> bool {
    // The leftover must be a Git working tree whose top level is this directory,
    // not a plain leftover folder nor a parent repository that happens to contain it.
    let Some(top) = git_output(run_root, &["rev-parse", "--show-toplevel"]) else {
        return false;
    };
    let top = top.trim();
    if top.is_empty() {
        return false;
    }
    match (std::fs::canonicalize(run_root), std::fs::canonicalize(top)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Finds the commit a turn worktree grew from, so the recovery diff also carries a
/// commit the agent made in the worktree, not only its uncommitted edits. It is the
/// merge base of the primary `HEAD` and the turn branch. It falls back to the
/// worktree `HEAD`, then to Git's empty tree when no commit exists.
fn turn_fork_base(repo_root: &Path, run_root: &Path) -> String {
    if let Some(name) = run_root.file_name().and_then(|n| n.to_str()) {
        let branch = format!("task/{name}");
        if let Some(mb) = git_output(repo_root, &["merge-base", "HEAD", branch.as_str()]) {
            let mb = mb.trim();
            if !mb.is_empty() {
                return mb.to_owned();
            }
        }
    }
    if let Some(head) = git_output(run_root, &["rev-parse", "HEAD"]) {
        let head = head.trim();
        if !head.is_empty() {
            return head.to_owned();
        }
    }
    // The turn worktree has no commit to fork from (an unborn or empty repository).
    // Use Git's empty tree, so a new file still reaches the saved patch and the
    // leaked worktree is still removed instead of kept forever.
    EMPTY_TREE_OID.to_owned()
}

/// Builds the crash-recovery diff of a turn worktree against `base`. The patch
/// carries every change the agent made in the worktree: committed, staged,
/// working-tree, new, and deleted files, with binary content and the executable
/// mode bit. A path that `.gitignore` excludes stays out, as for a normal turn
/// apply. `None` means git could not read the worktree; an empty result means the
/// worktree matches its base.
fn recovered_turn_diff(run_root: &Path, base: &str) -> Option<Vec<u8>> {
    // Stage every change so a new or a deleted file also reaches the diff.
    git_output(run_root, &["add", "-A"])?;
    git_output_bytes(run_root, &["diff", "--cached", "--binary", base, "--"])
}

/// Returns the session that owns a turn worktree, through the orchestration
/// worktree record and its owner file.
fn worktree_session(runtime: &DaemonRuntime, run_root: &Path) -> Option<String> {
    let run_root_str = run_root.to_string_lossy();
    let rows = runtime.orch.worktree_list().ok()?;
    let rec = rows.into_iter().find(|rec| rec.path == run_root_str)?;
    runtime.orch.worktree_owner(&rec.id)
}

/// Runs one git command in `run_root` with a throwaway `GIT_INDEX_FILE`, so the
/// verify never touches the worktree index. Returns whether git succeeded.
fn git_ok_with_index(run_root: &Path, index: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .args(args)
        .current_dir(run_root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_INDEX_FILE", index)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Saves `diff` as a private patch linked to `session`, fsyncs it through the
/// atomic writer, and verifies it applies onto `base` with `git apply --check`.
/// It returns the patch path. Any failure returns `Err`, so the caller keeps the
/// worktree. The file is `0600` and never lands inside the user repository.
fn save_recovered_patch(
    state_dir: &Path,
    run_root: &Path,
    base: &str,
    session: Option<&str>,
    slug: &str,
    diff: &[u8],
) -> Result<PathBuf, String> {
    let bucket = match session {
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') =>
        {
            s
        }
        _ => "unlinked",
    };
    let recovered = state_dir.join("recovered");
    srx_sys::ensure_private_dir(&recovered, "recovered-root").map_err(|e| e.to_string())?;
    let dir = recovered.join(bucket);
    srx_sys::ensure_private_dir(&dir, "recovered-turn-dir").map_err(|e| e.to_string())?;
    let path = dir.join(format!("{slug}.patch"));
    write_regular_atomic(&path, diff, "recovered-turn-patch").map_err(|e| e.to_string())?;
    srx_sys::harden_regular_file_mode_0600(&path, "recovered-turn-patch")
        .map_err(|e| e.to_string())?;
    // Verify the patch rebuilds the edits on the base tree, through a throwaway
    // index, so a patch that cannot apply never lets the worktree be removed.
    let index = dir.join(format!(".verify-{slug}.idx"));
    let _ = srx_sys::remove_regular_file_nofollow(&index, "recovered-turn-index");
    let path_str = path.to_string_lossy().into_owned();
    let verified = git_ok_with_index(run_root, &index, &["read-tree", base])
        && git_ok_with_index(
            run_root,
            &index,
            &[
                "apply",
                "--cached",
                "--check",
                "--binary",
                "--",
                path_str.as_str(),
            ],
        );
    let _ = srx_sys::remove_regular_file_nofollow(&index, "recovered-turn-index");
    if !verified {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "recovered-turn-patch");
        return Err("the saved patch did not verify against the turn base".to_owned());
    }
    Ok(path)
}

/// Saves the unsaved edits of a leaked turn worktree before it is removed. It
/// removes nothing; the caller acts on the [`TurnRecovery`] outcome.
fn recover_turn_worktree(runtime: &DaemonRuntime, run_root: &Path) -> TurnRecovery {
    let repo_root = runtime.config.workspace_root.as_path();
    // Only a confirmed absence of .git identifies a plain leftover. A failed
    // probe can also mean that Git or the worktree metadata is unavailable.
    if fs::symlink_metadata(run_root.join(".git"))
        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
    {
        return TurnRecovery::Clean;
    }
    let session = worktree_session(runtime, run_root);
    if !is_turn_git_worktree(run_root) {
        return TurnRecovery::Kept {
            reason: "Git could not identify the turn worktree".to_owned(),
            session,
        };
    }
    let base = turn_fork_base(repo_root, run_root);
    let Some(diff) = recovered_turn_diff(run_root, &base) else {
        return TurnRecovery::Kept {
            reason: "git could not read the turn worktree".to_owned(),
            session,
        };
    };
    if !diff.iter().any(|b| !b.is_ascii_whitespace()) {
        return TurnRecovery::Clean;
    }
    if diff.len() > MAX_RECOVERED_PATCH_BYTES {
        return TurnRecovery::Kept {
            reason: format!(
                "the diff is {} bytes, over the {MAX_RECOVERED_PATCH_BYTES}-byte cap",
                diff.len()
            ),
            session,
        };
    }
    let slug = run_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("turn");
    match save_recovered_patch(
        &runtime.config.state_dir,
        run_root,
        &base,
        session.as_deref(),
        slug,
        &diff,
    ) {
        Ok(patch) => TurnRecovery::Saved {
            patch,
            session,
            protected: deny_protected_diff(&diff).err(),
        },
        Err(reason) => TurnRecovery::Kept { reason, session },
    }
}

/// Builds the chat note that tells the user where the unsaved edits of a crashed
/// turn are and the command that applies them. It carries no delete command.
fn crash_recovery_note(
    workspace: &Path,
    patch: &Path,
    applies_clean: bool,
    protected: Option<&str>,
) -> String {
    let mut caveat = String::new();
    if !applies_clean {
        caveat.push_str("\nIt does not apply cleanly to your files as they are now.");
    }
    if let Some(reason) = protected {
        // A normal turn refuses this edit, so the user must know before they apply it.
        caveat.push_str(&format!(
            "\nIt changes a file that srxd protects ({}). Read the patch before you apply it.",
            reason.escape_debug()
        ));
    }
    format!(
        "The edits of this turn are not applied. The patch is at {}.{caveat}\nTo apply it, run: git -C {} apply {}",
        patch.display(),
        shell_single_quote(&workspace.to_string_lossy()),
        shell_single_quote(&patch.to_string_lossy()),
    )
}

/// Reports whether `patch` applies cleanly to the workspace as it is now, and writes
/// nothing. `git apply` inside a repository resolves paths from the repository top
/// level, so this also holds when `workspace` is a subfolder of the repository.
fn patch_applies_to_workspace(workspace: &Path, patch: &Path) -> bool {
    let patch_arg = patch.to_string_lossy();
    git_output(
        workspace,
        &["apply", "--check", "--binary", patch_arg.as_ref()],
    )
    .is_some()
}

/// Note for a kept worktree: the edits are not applied and stay in the folder.
fn kept_note(folder: &Path, reason: &str) -> String {
    format!(
        "The edits of this turn are not applied. srxd could not save them as a patch ({reason}), so it kept them in the worktree folder {}. Delete that folder when you no longer need the edits, and srxd forgets it at the next start.",
        folder.display(),
    )
}

/// What the caller does with a turn worktree after recovery.
#[derive(PartialEq, Eq)]
enum Reclaim {
    /// Recovery saved the edits, or there were none; the caller removes the folder.
    Remove,
    /// The edits could not be saved; the caller leaves the folder in place.
    Keep,
}

/// Path of the marker that records a kept turn worktree. It lives in the state
/// folder, not inside the turn folder, so it outlives the folder and a later
/// start can tell a kept folder from a fresh orphan and does not note it twice.
fn kept_marker_path(state_dir: &Path, run_root: &Path) -> Option<PathBuf> {
    let name = run_root.file_name().and_then(|n| n.to_str())?;
    Some(state_dir.join("kept-turns").join(name))
}

/// Reports whether this turn worktree is already marked kept.
fn kept_marker_present(state_dir: &Path, run_root: &Path) -> bool {
    kept_marker_path(state_dir, run_root).is_some_and(|p| p.exists())
}

/// Marks a turn worktree kept, so a later start keeps the folder and does not
/// recover or note it again.
fn write_kept_marker(state_dir: &Path, run_root: &Path) {
    let Some(p) = kept_marker_path(state_dir, run_root) else {
        return;
    };
    if let Some(dir) = p.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write(&p, b"kept\n");
}

/// Removes kept-turn markers whose folder is gone, so the user clears a kept
/// folder by deleting it and the marker set never grows without end.
fn sweep_kept_markers(runtime: &DaemonRuntime) {
    let dir = runtime.config.state_dir.join("kept-turns");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !runtime.orch.worktrees_dir.join(&name).exists() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Recovers a turn worktree that is about to be reclaimed, records the chat note,
/// and tells the caller whether to remove the folder or keep it. Every path that
/// reclaims a turn folder with possible unsaved edits goes through here: a reaped
/// dead lease, an orphan folder with no live lease (a secondary workspace, or a
/// crash between the worktree create and the lease write), and an agent process
/// that died mid-turn. So a crash never discards the edits without a word, and a
/// kept folder is noted only once. `known_session` names the session when the
/// caller knows it (a live turn whose agent died); otherwise the owner is read
/// from the worktree.
fn recover_before_reclaim(
    runtime: &DaemonRuntime,
    run_root: &Path,
    known_session: Option<&str>,
) -> Reclaim {
    if kept_marker_present(&runtime.config.state_dir, run_root) {
        return Reclaim::Keep;
    }
    match recover_turn_worktree(runtime, run_root) {
        TurnRecovery::Clean => Reclaim::Remove,
        TurnRecovery::Saved {
            patch,
            session,
            protected,
        } => {
            eprintln!(
                "srxd: saved the unsaved edits of a crashed turn to {}",
                patch.display()
            );
            let sid = known_session.map(str::to_owned).or(session);
            if let Some(sid) = sid.as_deref() {
                let workspace = runtime.resolve_session_workspace(sid);
                let applies = patch_applies_to_workspace(&workspace, &patch);
                runtime.record_crash_recovery_note(
                    sid,
                    &crash_recovery_note(&workspace, &patch, applies, protected.as_deref()),
                );
            }
            Reclaim::Remove
        }
        TurnRecovery::Kept { reason, session } => {
            eprintln!(
                "srxd: kept the worktree {} with unsaved edits ({reason})",
                run_root.display()
            );
            write_kept_marker(&runtime.config.state_dir, run_root);
            let sid = known_session.map(str::to_owned).or(session);
            if let Some(sid) = sid.as_deref() {
                runtime.record_crash_recovery_note(sid, &kept_note(run_root, &reason));
            }
            Reclaim::Keep
        }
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
        let result = self.cuj1_run_live_turn_inner(
            session_id, prompt, model_id, agent_mode, history, turn_id, false,
        );
        if let Ok(mut guard) = state().lock() {
            guard.in_flight.remove(session_id);
            guard.steers.remove(session_id);
        }
        result
    }

    /// Runs an ephemeral read-only `/btw` turn without touching an active turn's
    /// in-flight state, steers, control directory, or workspace files.
    pub(crate) fn cuj1_run_btw_turn(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        let read_only_mode = if agent_mode.trim().eq_ignore_ascii_case("plan") {
            "Plan"
        } else {
            "Explore"
        };
        self.cuj1_run_live_turn_inner(
            session_id,
            prompt,
            model_id,
            read_only_mode,
            history,
            turn_id,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn cuj1_run_live_turn_inner(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
        ephemeral_btw: bool,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        struct EphemeralDirGuard(Option<PathBuf>);
        impl Drop for EphemeralDirGuard {
            fn drop(&mut self) {
                if let Some(dir) = self.0.take() {
                    let _ = srx_sys::remove_dir_all_nofollow(&dir, "cuj1 btw dir");
                }
            }
        }

        let nonce = ephemeral_btw.then(|| uuid::Uuid::now_v7().simple().to_string());
        let (dir, offline_flag) = turn_paths(&self.config.state_dir, session_id, nonce.as_deref());
        let _ephemeral_dir_guard = EphemeralDirGuard(ephemeral_btw.then(|| dir.clone()));
        srx_sys::ensure_clean_dir(&dir, "cuj1 session dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("steer.txt"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("cancel"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("skip-verify"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("stream.txt"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("events.jsonl"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("model-error"), "cuj1 control flag");
        write_flag(&dir.join("bucket"), "active")?;
        if let Err(reason) = self.cuj1_check_budget(session_id) {
            write_flag(&dir.join("bucket"), "blocked")?;
            return Ok(Cuj1TurnOutput {
                assistant_text: reason,
                streamed_live: false,
                ttft_ms: 0,
                resolved_model: None,
                steers_ingested: Vec::new(),
            });
        }

        let Some(agent_bin) = locate_helper("srx-agent") else {
            return Ok(Cuj1TurnOutput {
                assistant_text:
                    "srx-agent helper is missing. Rebuild the 21-crate CUJ 1 core and retry."
                        .to_owned(),
                streamed_live: false,
                ttft_ms: 0,
                resolved_model: None,
                steers_ingested: Vec::new(),
            });
        };
        let airgap = env_flag_truthy("SRX_AIRGAP");
        let session_offline = offline_flag.is_file();
        let offline_mode = saved_mode_is_offline(&self.config.state_dir)
            || session_offline
            || airgap
            || user_config_egress_is_airgap(None);
        let mut cloud_proxy = None;
        let mut cloud_account_id: Option<[u8; 16]> = None;
        let (host, port, protocol) = if let Some(endpoint) = llm_endpoint_from_env() {
            endpoint
        } else {
            let try_cloud_first =
                should_try_cloud_before_saved_local(offline_mode, &self.config.state_dir, model_id);
            let saved_local = llm_endpoint_from_state(&self.config.state_dir);
            let cloud_cred_first = if try_cloud_first {
                read_cloud_credential_for_turn(self, session_id, model_id, true)
            } else {
                None
            };
            if let Some(cred) = cloud_cred_first {
                match spawn_cloud_proxy(&self.config.state_dir, &cred) {
                    Ok(guard) => {
                        let endpoint = ("127.0.0.1".to_owned(), guard.port, guard.protocol.clone());
                        cloud_account_id = cred.account_id;
                        cloud_proxy = Some(guard);
                        endpoint
                    }
                    Err(err) => {
                        let _ = write_flag(&dir.join("model-error"), "proxy_start_failed");
                        let _ = write_flag(&dir.join("bucket"), "failed");
                        return Ok(Cuj1TurnOutput {
                            assistant_text: format!("Cloud API proxy failed to start: {err}"),
                            streamed_live: false,
                            ttft_ms: 0,
                            resolved_model: None,
                            steers_ingested: Vec::new(),
                        });
                    }
                }
            } else if try_cloud_first
                && is_explicit_cloud_model_id(model_id)
                && saved_local.is_some()
            {
                let _ = write_flag(&dir.join("model-error"), "no_cloud_credential");
                let _ = write_flag(&dir.join("bucket"), "failed");
                return Ok(Cuj1TurnOutput {
                    assistant_text: format!(
                        "Cloud model '{model_id}' has no cloud credential, and a saved local endpoint exists in llm-endpoint.toml. Run `srx auth login` to use the cloud route, or run `srx models clear` to remove the saved local endpoint."
                    ),
                    streamed_live: false,
                    ttft_ms: 0,
                    resolved_model: None,
                    steers_ingested: Vec::new(),
                });
            } else if let Some(endpoint) = saved_local {
                endpoint
            } else if !offline_mode {
                if let Some(cred) = read_cloud_credential_for_turn(self, session_id, model_id, true)
                {
                    match spawn_cloud_proxy(&self.config.state_dir, &cred) {
                        Ok(guard) => {
                            let endpoint =
                                ("127.0.0.1".to_owned(), guard.port, guard.protocol.clone());
                            cloud_account_id = cred.account_id;
                            cloud_proxy = Some(guard);
                            endpoint
                        }
                        Err(err) => {
                            let _ = write_flag(&dir.join("model-error"), "proxy_start_failed");
                            let _ = write_flag(&dir.join("bucket"), "failed");
                            return Ok(Cuj1TurnOutput {
                                assistant_text: format!("Cloud API proxy failed to start: {err}"),
                                streamed_live: false,
                                ttft_ms: 0,
                                resolved_model: None,
                                steers_ingested: Vec::new(),
                            });
                        }
                    }
                } else if let Some(endpoint) = probe_loopback_engine() {
                    endpoint
                } else {
                    let _ = write_flag(&dir.join("model-error"), "no_endpoint");
                    let _ = write_flag(&dir.join("bucket"), "failed");
                    return Ok(Cuj1TurnOutput {
                        assistant_text: empty_laptop_guidance(),
                        streamed_live: false,
                        ttft_ms: 0,
                        resolved_model: None,
                        steers_ingested: Vec::new(),
                    });
                }
            } else if let Some(endpoint) = probe_loopback_engine() {
                endpoint
            } else {
                let _ = write_flag(&dir.join("model-error"), "no_endpoint");
                let _ = write_flag(&dir.join("bucket"), "failed");
                return Ok(Cuj1TurnOutput {
                    assistant_text: empty_laptop_guidance(),
                    streamed_live: false,
                    ttft_ms: 0,
                    resolved_model: None,
                    steers_ingested: Vec::new(),
                });
            }
        };

        // Resolve the internal default model to a model the local engine serves.
        // Without this, `srxd` sends `sharbh-local-default`, which Ollama rejects
        // with HTTP 404, so the first chat on a fresh engine fails. An explicit
        // `--model` or a saved endpoint model wins and is never replaced here. The
        // choice is cached per session and endpoint, so a chat keeps one model and
        // runs at most one list query per session.
        let mut effective_model = model_id.to_owned();
        let mut resolved_model: Option<String> = None;
        let model_query_host = host.clone();
        let model_query_port = port;
        if cloud_proxy.is_none() && model_id == LOCAL_DEFAULT_MODEL_ID {
            let endpoint_key = format!("{host}:{port}");
            let cached = state().lock().ok().and_then(|s| {
                s.resolved_models
                    .get(session_id)
                    .filter(|(ek, _)| ek == &endpoint_key)
                    .map(|(_, m)| m.clone())
            });
            if let Some(m) = cached {
                effective_model = m.clone();
                resolved_model = Some(m);
            } else {
                match crate::modellist::query_local_models(&host, port) {
                    crate::modellist::ModelListOutcome::Models(list) => {
                        if let Some(chosen) = list.into_iter().next() {
                            if let Ok(mut s) = state().lock() {
                                s.resolved_models
                                    .insert(session_id.to_owned(), (endpoint_key, chosen.clone()));
                            }
                            effective_model = chosen.clone();
                            resolved_model = Some(chosen);
                        }
                    }
                    crate::modellist::ModelListOutcome::EmptyOllama => {
                        let _ = write_flag(&dir.join("model-error"), "empty_ollama");
                        let _ = write_flag(&dir.join("bucket"), "failed");
                        return Ok(Cuj1TurnOutput {
                            assistant_text:
                                "Ollama runs but has no model. Run: `ollama pull <name>`, then retry."
                                    .to_owned(),
                            streamed_live: false,
                            ttft_ms: 0,
                            resolved_model: None,
                            steers_ingested: Vec::new(),
                        });
                    }
                    crate::modellist::ModelListOutcome::Unavailable => {}
                }
            }
        }
        if let Some(proxy) = cloud_proxy.as_ref() {
            let (cloud_model, changed) =
                resolve_cloud_model_for_provider(&proxy.provider, &effective_model);
            effective_model = cloud_model;
            if changed.is_some() {
                resolved_model = changed;
            }
        }

        let workspace = self.resolve_session_workspace_strict(session_id)?;
        let (agent_mode, restricted) = turn_mode_for_workspace(&workspace, agent_mode);
        let warning = "Read-only mode. This folder cannot provide an isolated turn or undo. Open a Git repository root with a commit to edit files.\n";
        if restricted {
            emit_cuj1_text_delta(self, session_id, turn_id, warning);
        }
        let same_primary =
            fs::canonicalize(&workspace).ok() == fs::canonicalize(&self.config.workspace_root).ok();
        let mut run_root = workspace.clone();
        let mut isolated = false;
        let mut secondary_guard: Option<SecondaryWorktreeGuard> = None;
        // Track the primary chat-turn worktree so the turn can remove it at the
        // end, but only when the turn applied cleanly or produced no change.
        let mut primary_turn = false;
        let mut turn_lease: Option<[u8; 16]> = None;
        let mut turn_worktree_disposable = false;
        // Plan the isolated worktree, but do not create it until the agent
        // emits a mutating tool call. Read-only turns stay on the workspace.
        let lazy_plan = if !is_read_only_agent_mode(agent_mode) && !ephemeral_btw {
            let nonce = uuid::Uuid::now_v7().simple().to_string();
            let nonce = &nonce[..TURN_WORKTREE_NONCE_LEN.min(nonce.len())];
            let slug = format!("{TURN_WORKTREE_PREFIX}{nonce}");
            Some(LazyTurnPlan {
                path: self.orch.worktrees_dir.join(&slug),
                slug,
                same_primary,
                workspace: workspace.clone(),
            })
        } else {
            None
        };
        let need_worktree_path = dir.join("need-worktree");
        let worktree_fail_path = dir.join("worktree-fail");
        let worktree_ready_path = dir.join("worktree-ready");
        let _ = srx_sys::remove_regular_file_nofollow(&need_worktree_path, "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&worktree_fail_path, "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&worktree_ready_path, "cuj1 control flag");
        let lazy_created = AtomicBool::new(false);
        let lazy_lease: Mutex<Option<[u8; 16]>> = Mutex::new(None);
        let lazy_baseline: Mutex<Option<BTreeMap<String, SeedSnap>>> = Mutex::new(None);

        let steer_path = dir.join("steer.txt");
        let cancel_path = dir.join("cancel");
        let stream_path = dir.join("stream.txt");
        let events_path = dir.join("events.jsonl");
        let todos_path = dir.join("todos.json");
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
            effective_model.clone(),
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
            "--events-file".to_owned(),
            events_path.to_string_lossy().into_owned(),
            "--approval-dir".to_owned(),
            approval_bridge.dir().to_string_lossy().into_owned(),
        ];
        if !ephemeral_btw {
            args.push("--todos-file".to_owned());
            args.push(todos_path.to_string_lossy().into_owned());
        }
        args.extend(srx_sys::parent_pid_args());
        if let Some(hp) = history_file.as_ref() {
            args.push("--history-file".to_owned());
            args.push(hp.to_string_lossy().into_owned());
        }
        // History clamping can drop a web frame, so the latch travels as a flag too.
        if self.chat_session_web_tainted(session_id)
            || (ephemeral_btw && srx_proto::contains_untrusted_web(prompt))
        {
            args.push("--untrusted-web".to_owned());
        }
        if let Some(plan) = lazy_plan.as_ref() {
            // Mutations land in the turn worktree. The Restore Point covers undo.
            args.push("--ephemeral-checkpoints".to_owned());
            args.push("--lazy-turn-worktree".to_owned());
            args.push(plan.path.to_string_lossy().into_owned());
            args.push("--lazy-turn-need".to_owned());
            args.push(need_worktree_path.to_string_lossy().into_owned());
            args.push("--lazy-turn-fail".to_owned());
            args.push(worktree_fail_path.to_string_lossy().into_owned());
            args.push("--lazy-turn-ready".to_owned());
            args.push(worktree_ready_path.to_string_lossy().into_owned());
        } else {
            args.push("--state-dir".to_owned());
            args.push(self.config.state_dir.to_string_lossy().into_owned());
        }
        let mut stdin_bytes = None;
        if let Some(proxy) = cloud_proxy.as_ref() {
            args.push("--upstream-host".to_owned());
            args.push(proxy.upstream_host.clone());
            args.push("--request-path".to_owned());
            args.push(proxy.request_path.clone());
            args.push("--receipt-stdin".to_owned());
            stdin_bytes = Some(proxy.receipt_seed_hex.as_bytes().to_vec());
        }
        let mut extra_env = worktree_spawn_env(self, &run_root);
        if lazy_plan.is_none() {
            extra_env.extend(crate::KEYRING_ENV.iter().filter_map(|key| {
                let value = std::env::var(key).ok()?;
                Some(((*key).to_owned(), value))
            }));
        }
        let started_at = Instant::now();
        let done = AtomicBool::new(false);
        // Milliseconds since `started_at` of the most recent turn progress. The
        // tailer stores a fresh value on any model byte or open approval. The
        // worker runner stops the turn only after the silence budget with no
        // update. `stalled` records a silence stop, so the turn reports a clear
        // timeout, not a silent empty reply.
        let last_progress_ms = AtomicU64::new(0);
        let stalled = AtomicBool::new(false);
        let mut shown = 0usize;
        let mut events_shown = 0usize;
        let mut first_token_ms: Option<u64> = None;
        let run_result = std::thread::scope(|scope| {
            let tail_done = &done;
            let tail_stream_path = &stream_path;
            let tail_events_path = &events_path;
            let tail_shown = &mut shown;
            let tail_events_shown = &mut events_shown;
            let tail_first = &mut first_token_ms;
            let tail_approval = &mut approval_bridge;
            let tail_progress = &last_progress_ms;
            let tail_lazy = lazy_plan.as_ref();
            let tail_need = &need_worktree_path;
            let tail_fail = &worktree_fail_path;
            let tail_ready = &worktree_ready_path;
            let tail_created = &lazy_created;
            let tail_lease = &lazy_lease;
            let tail_baseline = &lazy_baseline;
            let tailer = scope.spawn(move || {
                while !tail_done.load(Ordering::Relaxed) {
                    let before = *tail_shown;
                    let events_before = *tail_events_shown;
                    publish_stream_deltas(
                        self,
                        session_id,
                        turn_id,
                        tail_stream_path,
                        tail_shown,
                        started_at,
                        tail_first,
                    );
                    publish_tool_events(
                        self,
                        session_id,
                        turn_id,
                        tail_events_path,
                        tail_events_shown,
                    );
                    if let Some(plan) = tail_lazy {
                        poll_lazy_turn_worktree(
                            self,
                            plan,
                            session_id,
                            LazyTurnPoll {
                                need_flag: tail_need,
                                fail_flag: tail_fail,
                                ready_flag: tail_ready,
                                created: tail_created,
                                lease_slot: tail_lease,
                                baseline_slot: tail_baseline,
                            },
                        );
                    }
                    tail_approval.poll(self, session_id, turn_id);
                    if *tail_shown > before
                        || *tail_events_shown > events_before
                        || tail_approval.in_flight.is_some()
                    {
                        tail_progress
                            .store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                    }
                    std::thread::sleep(CUJ1_STREAM_POLL_INTERVAL);
                }
            });
            let out = crate::run_worker_json_progress(
                &agent_bin,
                &args,
                stdin_bytes.as_deref(),
                &extra_env,
                &cancel_path,
                CUJ1_TURN_SILENCE_BUDGET,
                CUJ1_TURN_CANCEL_GRACE,
                started_at,
                &last_progress_ms,
                &stalled,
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
        publish_tool_events(self, session_id, turn_id, &events_path, &mut events_shown);
        let stdout = match run_result {
            Ok(bytes) => bytes,
            Err(err) => {
                if let Some(plan) = lazy_plan.as_ref()
                    && plan.path.is_dir()
                {
                    // The agent process died mid-turn. The turn folder may hold
                    // unsaved edits. Route it through the one recovery function
                    // before removal, so a killed agent never discards the work
                    // without a word, then do the context-specific removal only
                    // when recovery says the folder is safe to remove.
                    if recover_before_reclaim(self, &plan.path, Some(session_id)) == Reclaim::Remove
                    {
                        if plan.same_primary {
                            remove_turn_worktree(
                                self,
                                &plan.path,
                                lazy_lease.lock().ok().and_then(|slot| *slot),
                            );
                        } else {
                            SecondaryWorktreeGuard::remove_now(&plan.workspace, &plan.path);
                        }
                    }
                }
                write_flag(&dir.join("bucket"), "failed")?;
                return Ok(Cuj1TurnOutput {
                    assistant_text: format!("Live agent turn failed: {err}"),
                    streamed_live: shown > 0,
                    ttft_ms: first_token_ms.unwrap_or(0),
                    resolved_model: resolved_model.clone(),
                    steers_ingested: Vec::new(),
                });
            }
        };
        if let Some(plan) = lazy_plan.as_ref()
            && plan.path.is_dir()
        {
            run_root = plan.path.clone();
            isolated = true;
            turn_lease = lazy_lease.lock().ok().and_then(|slot| *slot);
            if plan.same_primary {
                primary_turn = true;
            } else {
                secondary_guard = Some(SecondaryWorktreeGuard::keep_until_verified(
                    plan.workspace.clone(),
                    plan.path.clone(),
                ));
            }
        }
        let turn_seed_baseline = if isolated {
            lazy_baseline
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .or_else(|| turn_baseline(&run_root))
        } else {
            None
        };
        drop(cloud_proxy);
        let parsed: AgentRunJson = serde_json::from_slice(&stdout).unwrap_or(AgentRunJson {
            final_text: String::from_utf8_lossy(&stdout).into_owned(),
            halted: false,
            events: Vec::new(),
        });
        // The agent reports each steer it folded into this turn as a SteerIngested
        // event (#2125). The caller records each as a user node and marks its
        // inbox entry delivered, so the folded message is in the history and not
        // left queued.
        let steers_ingested = steers_from_events(&parsed.events);
        // A model-call failure during the goal loop ends the run as a halt with a
        // transport reason. The note is a short, safe message; it never carries
        // the raw detail, which can hold a server body, an address, or a key.
        let halt_reason = if parsed.halted {
            halt_reason_from_events(&parsed.events)
        } else {
            None
        };
        if let (Some(aid), Some(reason)) = (cloud_account_id, halt_reason.as_deref()) {
            let _ = record_cuj1_cloud_fault(self, aid, reason);
        }
        let model_note = halt_reason.as_deref().and_then(model_failure_note);
        // When the user named a model the server does not have, the generic 404
        // note is not enough. Name the requested model and, when the engine lists
        // them, the installed models. The engine list is untrusted, so `modellist`
        // sanitizes and caps every name; the engine error body is never copied.
        let model_note = match model_note {
            Some(note)
                if model_id != LOCAL_DEFAULT_MODEL_ID
                    && note == "The model request failed (HTTP 404)." =>
            {
                let requested = crate::modellist::sanitize_display_name(model_id);
                let mut enriched = format!("{note} The model '{requested}' is not on the server.");
                if let crate::modellist::ModelListOutcome::Models(list) =
                    crate::modellist::query_local_models(&model_query_host, model_query_port)
                    && !list.is_empty()
                {
                    enriched.push_str(&format!(" Installed: {}.", list.join(", ")));
                }
                Some(enriched)
            }
            other => other,
        };
        // `srxd` stopped the turn because the model made no progress for the
        // silence budget. Report it like any model failure: a clear line, a
        // `model-error` flag for the exit code, and the partial reply kept. A
        // user `/interrupt` does not set `stalled`, so it keeps its own path.
        let model_note = if stalled.load(Ordering::Relaxed) {
            Some(model_note.unwrap_or_else(|| {
                format!(
                    "The model sent nothing for {}s. srxd stopped the turn. Retry later.",
                    CUJ1_TURN_SILENCE_BUDGET.as_secs()
                )
            }))
        } else {
            model_note
        };
        // A step, round, repeat, spend, or breaker limit also halts the turn,
        // but with an empty final text. Without a note it reads as an empty
        // success with exit 0. Map it like any model stop: a clear line plus a
        // `model-error` flag, so the user learns the cause and a script sees a
        // non-zero exit. Transport and stall halts above keep their own notes.
        let model_note = match model_note {
            Some(note) => Some(note),
            None => halt_reason.as_deref().and_then(halt_limit_note),
        };
        if !parsed.halted
            && model_note.is_none()
            && let Some(aid) = cloud_account_id
        {
            let _ = record_cuj1_cloud_success(self, aid);
        }
        let mut assistant = parsed.final_text;
        if assistant.trim().is_empty() && model_note.is_none() {
            assistant = empty_turn_summary(agent_mode, &parsed.events);
        }
        if restricted {
            assistant.insert_str(0, warning);
        }
        let streamed_live = shown > 0;
        let ttft_ms = first_token_ms.unwrap_or(0);
        // An interrupt left the `cancel` flag for this turn. Tell the user the turn
        // stopped; the verify/apply note below still reports whether edits landed.
        let cancelled = dir.join("cancel").is_file();
        // A stalled model also leaves the flag, but no user stopped that turn.
        let interrupted = cancelled && !stalled.load(Ordering::Relaxed);
        if cancelled {
            let note = "\nTurn interrupted.";
            assistant.push_str(note);
            if streamed_live {
                emit_cuj1_text_delta(self, session_id, turn_id, note);
            }
        }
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

        // The agent compacted the chat to stay inside the model context window.
        // Compaction ran silently before, so a healthy turn dropped older context
        // with no sign to the user. Report it on the same channel as the other
        // turn notes. A turn that could not shrink ends in `model_note`, which
        // already explains the full chat, so this runs only on a healthy turn.
        if model_note.is_none() && chat_was_compacted(&parsed.events) {
            let note = "\nThe chat was compacted to fit the model context window.";
            assistant.push_str(note);
            if streamed_live {
                emit_cuj1_text_delta(self, session_id, turn_id, note);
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
                // A blank line separates the partial answer the user saw from the
                // failure note, so the kept text and the note read as two parts.
                format!("\n\n{note}")
            };
            assistant.push_str(&piece);
            if streamed_live {
                emit_cuj1_text_delta(self, session_id, turn_id, &piece);
            }
            let _ = write_flag(&dir.join("model-error"), "transport");
        }

        if isolated {
            let Some(diff) = turn_applied_diff(&run_root, turn_seed_baseline.as_ref()) else {
                // git could not read the turn as a diff (for example a non-UTF-8
                // path). Keep the worktree and tell the person, so the edits are
                // never discarded without a word, and save no Restore Point.
                let note = format!(
                    "\nThe turn edits could not be read as a diff. srxd kept the edits in {} and removes that worktree when it next starts. No Restore Point was saved.",
                    shell_single_quote(&run_root.display().to_string())
                );
                assistant.push_str(&note);
                if streamed_live {
                    emit_cuj1_text_delta(self, session_id, turn_id, &note);
                }
                let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
                write_flag(&dir.join("bucket"), "failed")?;
                return Ok(Cuj1TurnOutput {
                    assistant_text: assistant,
                    streamed_live,
                    ttft_ms,
                    resolved_model: resolved_model.clone(),
                    steers_ingested: steers_ingested.clone(),
                });
            };
            if diff.iter().any(|b| !b.is_ascii_whitespace()) {
                if is_read_only_agent_mode(agent_mode) {
                    if ephemeral_btw {
                        if primary_turn {
                            remove_turn_worktree(self, &run_root, turn_lease);
                        } else if let Some(guard) = secondary_guard.as_mut() {
                            guard.mark_disposable();
                        }
                    }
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
                        resolved_model: resolved_model.clone(),
                        steers_ingested: steers_ingested.clone(),
                    });
                }
                let protected_in_diff = protected_paths_in_diff(&diff);
                if !protected_in_diff.is_empty() {
                    // A run_command write reached the diff, so the whole patch is
                    // skipped. Name it together with any edit-tool refusal of this
                    // turn, so one note lists every protected file, each once.
                    let mut protected = protected_in_diff;
                    for rel in protected_paths_refused_in_events(&parsed.events) {
                        if !protected.iter().any(|seen| seen == &rel) {
                            protected.push(rel);
                        }
                    }
                    let note = protected_paths_note(&protected, true);
                    assistant.push_str(&note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, &note);
                    }
                    write_flag(&dir.join("bucket"), "blocked")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                        resolved_model: resolved_model.clone(),
                        steers_ingested: steers_ingested.clone(),
                    });
                }
                // The user stopped the agent between two edits, and no Quick Check
                // ran. Keep the user's files as they are, and save the patch, so the
                // work is not lost. An interrupt during the Quick Check comes later
                // and only skips the check.
                if interrupted {
                    let patch = crate::restore::save_unapplied_patch(
                        &self.config.state_dir,
                        session_id,
                        SystemClock.now_ns(),
                        &diff,
                    )?;
                    let note = interrupted_patch_note(&workspace, &patch);
                    assistant.push_str(&note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, &note);
                    }
                    // The patch text has no content for a binary file, so the
                    // worktree then holds the only copy.
                    let marker = b"\nBinary files ";
                    let has_binary = diff.windows(marker.len()).any(|part| part == marker);
                    if primary_turn && !has_binary {
                        remove_turn_worktree(self, &run_root, turn_lease);
                    }
                    let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
                    write_flag(&dir.join("bucket"), "ready")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                        resolved_model: resolved_model.clone(),
                        steers_ingested: steers_ingested.clone(),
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
                            let note = if std::str::from_utf8(&diff).is_err() {
                                let changed = diff_paths(&diff);
                                let patch_diff = dir.join("patch.diff");
                                let apply_ok = turn_patch_applies(&workspace, &patch_diff);
                                non_utf8_apply_skipped_note(
                                    &changed,
                                    &run_root,
                                    &workspace,
                                    &patch_diff,
                                    apply_ok,
                                )
                            } else {
                                format!("\nQuick Check failed. Apply skipped. {reason}")
                            };
                            assistant.push_str(&note);
                            if streamed_live {
                                emit_cuj1_text_delta(self, session_id, turn_id, &note);
                            }
                            // This return skips the note at the end of the turn.
                            let refused = protected_paths_refused_in_events(&parsed.events);
                            if !refused.is_empty() {
                                let pnote = protected_paths_note(&refused, false);
                                assistant.push_str(&pnote);
                                if streamed_live {
                                    emit_cuj1_text_delta(self, session_id, turn_id, &pnote);
                                }
                            }
                            write_flag(&dir.join("bucket"), "failed")?;
                            return Ok(Cuj1TurnOutput {
                                assistant_text: assistant,
                                streamed_live,
                                ttft_ms,
                                resolved_model: resolved_model.clone(),
                                steers_ingested: steers_ingested.clone(),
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
                if let Err(err) = self.cuj1_save_restore_point(session_id, &workspace, &diff) {
                    let _ = write_flag(&dir.join("bucket"), "failed");
                    return Err(err);
                }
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
                    // The edit now lives in the workspace and the Restore Point,
                    // so the turn worktree holds nothing unsaved.
                    turn_worktree_disposable = true;
                    "\nRestore Point saved. Patch applied.".to_owned()
                };
                assistant.push_str(&apply_note);
                if streamed_live {
                    emit_cuj1_text_delta(self, session_id, turn_id, &apply_note);
                }
            } else {
                // The turn produced no change, so its worktree holds nothing to
                // keep and can be removed at the end of the turn.
                turn_worktree_disposable = true;
            }
        }
        // A write that an edit tool refused leaves no diff. Name it here, because the
        // model can say that it wrote the file.
        let refused = protected_paths_refused_in_events(&parsed.events);
        if !refused.is_empty() {
            let note = protected_paths_note(&refused, false);
            assistant.push_str(&note);
            if streamed_live {
                emit_cuj1_text_delta(self, session_id, turn_id, &note);
            }
        }
        if turn_worktree_disposable {
            if primary_turn {
                remove_turn_worktree(self, &run_root, turn_lease);
            } else if let Some(guard) = secondary_guard.as_mut() {
                guard.mark_disposable();
            }
        }
        let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
        write_flag(&dir.join("bucket"), "ready")?;
        Ok(Cuj1TurnOutput {
            assistant_text: assistant,
            streamed_live,
            ttft_ms,
            resolved_model,
            steers_ingested,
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
        diff: &[u8],
        dir: &Path,
        detect_root: &Path,
    ) -> Result<String, String> {
        let diff_path = dir.join("patch.diff");
        write_regular_atomic(&diff_path, diff, "cuj1 patch diff").map_err(|e| e.to_string())?;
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

    pub(crate) fn resolve_session_workspace_strict(
        &self,
        session_id: &str,
    ) -> Result<PathBuf, DaemonError> {
        if let Some(uuid) = parse_session_uuid(session_id)
            && let Ok(db) = self.kernel_db.lock()
            && let Ok(Some(row)) = db.get_chat_session(*uuid.as_bytes())
        {
            if let Some(wt_id) = row
                .worktree_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let rec = self.orch.find_worktree(wt_id).map_err(|_| {
                    eprintln!(
                        "srxd: bound worktree missing session_id={session_id} worktree_id={wt_id}"
                    );
                    DaemonError::BadRequest(format!("bound worktree {wt_id} is unavailable"))
                })?;
                return self.orch.verified_worktree_dir(&rec).map_err(|e| {
                    eprintln!(
                        "srxd: bound worktree unverified session_id={session_id} worktree_id={wt_id} reason={e}"
                    );
                    DaemonError::BadRequest(format!("bound worktree {wt_id} is unavailable"))
                });
            }
            if let Some(valid) = validate_session_workspace_dir(&row.repo_id) {
                return Ok(valid);
            }
        }
        Ok(self.config.workspace_root.clone())
    }

    pub(crate) fn resolve_session_workspace(&self, session_id: &str) -> PathBuf {
        self.resolve_session_workspace_strict(session_id)
            .unwrap_or_else(|_| self.config.workspace_root.clone())
    }

    pub fn cuj1_save_restore_point(
        &self,
        session_id: &str,
        workspace: &Path,
        diff: &[u8],
    ) -> Result<(), DaemonError> {
        let head =
            git_output(workspace, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
        let now_ns = SystemClock.now_ns();
        let (rel_paths, complete) = parse_diff_paths(diff);
        if !complete || (!diff.is_empty() && rel_paths.is_empty()) {
            return Err(DaemonError::BadRequest(
                "Cannot save a Restore Point. Git reported an unsupported file name.".to_owned(),
            ));
        }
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
        let workspace = self.resolve_session_workspace_strict(session_id)?;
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
        let workspace = self.resolve_session_workspace_strict(session_id)?;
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
        let workspace = self.resolve_session_workspace_strict(session_id)?;
        undo_changed_files(
            &self.config.state_dir,
            &workspace,
            stems,
            self.restore_keys.as_ref(),
        )
    }
}

fn diff_paths(diff: &[u8]) -> Vec<String> {
    parse_diff_paths(diff).0
}

/// Git quotes UTF-8 names as octal bytes. Decode before UTF-8 validation.
fn git_header_path(raw: &str) -> Option<String> {
    if !raw.starts_with('"') {
        return Some(raw.to_owned());
    }
    let mut bytes = raw.strip_prefix('"')?.strip_suffix('"')?.bytes();
    let mut decoded = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let escaped = match bytes.next()? {
            b'"' => b'"',
            b'\\' => b'\\',
            first @ b'0'..=b'3' => {
                let second = bytes.next()?.checked_sub(b'0')?;
                let third = bytes.next()?.checked_sub(b'0')?;
                if second > 7 || third > 7 {
                    return None;
                }
                ((first - b'0') << 6) | (second << 3) | third
            }
            _ => return None,
        };
        decoded.push(escaped);
    }
    String::from_utf8(decoded).ok()
}

fn parse_diff_paths(diff: &[u8]) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut complete = true;
    let (mut old, mut new) = (0u64, 0u64);
    for raw_line in diff.split(|&b| b == b'\n') {
        if old > 0 || new > 0 {
            match raw_line.first() {
                Some(b'-') => old = old.saturating_sub(1),
                Some(b'+') => new = new.saturating_sub(1),
                Some(b'\\') => {}
                _ => {
                    old = old.saturating_sub(1);
                    new = new.saturating_sub(1);
                }
            }
            continue;
        }
        let Ok(line) = std::str::from_utf8(raw_line) else {
            complete = false;
            continue;
        };
        let line = line.trim_end_matches('\r');
        if let Some(counts) = crate::orchestration::hunk_line_counts(line) {
            (old, new) = counts;
            continue;
        }
        let (raw, prefix) = if let Some(path) = line.strip_prefix("--- ") {
            (path.split('\t').next().unwrap_or_default(), "a/")
        } else if let Some(path) = line.strip_prefix("+++ ") {
            (path.split('\t').next().unwrap_or_default(), "b/")
        } else if let Some(path) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            (path, "")
        } else if let Some(pair) = line.strip_prefix("diff --git ") {
            // Mode-only changes lack --- and +++ lines. Equal paths have equal
            // encoded lengths even when the name contains " b/".
            let Some((left, rest)) = pair.split_at_checked(pair.len() / 2) else {
                continue;
            };
            let Some(right) = rest.strip_prefix(' ') else {
                continue;
            };
            if !left
                .strip_prefix("a/")
                .zip(right.strip_prefix("b/"))
                .or_else(|| left.strip_prefix("\"a/").zip(right.strip_prefix("\"b/")))
                .is_some_and(|(a, b)| a == b)
            {
                continue;
            }
            (left, "a/")
        } else {
            continue;
        };
        if raw == "/dev/null" {
            continue;
        }
        let path = git_header_path(raw);
        let Some(rel) = path.as_deref().and_then(|p| p.strip_prefix(prefix)) else {
            complete = false;
            continue;
        };
        if is_unsafe_rel(rel) || rel.contains('\\') {
            complete = false;
            continue;
        }
        if seen.insert(rel.to_owned()) {
            out.push(rel.to_owned());
        }
    }
    (out, complete)
}

/// Returns a string safe to pass as one POSIX shell argument.
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Reports whether the saved turn patch still applies to the workspace.
/// Runs `git apply --check`, which changes no file.
fn turn_patch_applies(workspace: &Path, patch_diff: &Path) -> bool {
    let pd = patch_diff.to_string_lossy();
    git_output_bytes(workspace, &["apply", "--check", &pd]).is_some()
}

/// Builds the turn note for a diff that is not UTF-8 text. Quick Check cannot
/// read such a diff, so srxd does not apply the patch. The edits stay in the
/// turn worktree, which the next daemon start removes (issue 2180), so the
/// note prints a recovery command when the saved patch still applies.
fn non_utf8_apply_skipped_note(
    changed: &[String],
    worktree: &Path,
    workspace: &Path,
    patch_diff: &Path,
    apply_ok: bool,
) -> String {
    let files = match changed.len() {
        0 => "A file in this turn is not UTF-8 text.".to_owned(),
        1 => format!("{} is not UTF-8 text.", shell_single_quote(&changed[0])),
        _ => {
            let shown: Vec<String> = changed
                .iter()
                .take(3)
                .map(|p| shell_single_quote(p))
                .collect();
            format!(
                "One of these files is not UTF-8 text: {}.",
                shown.join(", ")
            )
        }
    };
    let mut note = format!(
        "\nThe changes were not applied: {files} srxd kept the edits in {} and removes that worktree when it next starts.",
        shell_single_quote(&worktree.display().to_string())
    );
    if apply_ok {
        note.push_str(&format!(
            " They were not checked. To apply them by hand before your next message, run: git -C {} apply {}",
            shell_single_quote(&workspace.display().to_string()),
            shell_single_quote(&patch_diff.display().to_string()),
        ));
    }
    note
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
    let diff =
        srx_sys::read_regular_file_capped(&diff_path, MAX_CUJ1_ARTIFACT_BYTES, "restore diff")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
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

fn apply_diff(workspace: &Path, diff: &[u8]) -> Result<(), String> {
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
        stdin.write_all(diff).map_err(|e| e.to_string())?;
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

/// Builds the note for an interrupted turn whose edits stay out of the workspace.
fn interrupted_patch_note(workspace: &Path, patch: &Path) -> String {
    format!(
        "\nThe edits of this turn are not applied. The patch is at {path}.\nTo apply it, run: git -C {root} apply {quoted}",
        path = patch.display(),
        root = shell_quote(&workspace.to_string_lossy()),
        quoted = shell_quote(&patch.to_string_lossy()),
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

/// Lists every protected path the diff would write, in first-seen order and
/// deduplicated. `diff_paths` already drops control characters, invisible
/// format characters, and traversal, so a name here is safe to show in a note,
/// the same rule as other file names in turn notes.
fn protected_paths_in_diff(diff: &[u8]) -> Vec<String> {
    diff_paths(diff)
        .into_iter()
        .filter(|rel| is_protected_path(rel))
        .collect()
}

fn deny_protected_diff(diff: &[u8]) -> Result<(), String> {
    match protected_paths_in_diff(diff).into_iter().next() {
        Some(rel) => Err(format!("protected path: {rel}")),
        None => Ok(()),
    }
}

/// Lists the workspace paths the agent's edit tools refused because Sharbh
/// protects them, read from the turn `events`. It looks only at a `write_file`,
/// `edit_file`, or `apply_patch` event, so a `run_command` that writes the same
/// sentence to its failed output cannot forge a refusal. On such a tool, a
/// refused write returns `ok=false` with the fixed marker `srx-agent` writes
/// (a `ToolCompleted` event, or a `ToolDenied` reason for a policy denial); an
/// `apply_patch` with many hunks wraps the marker, so the file name is read from
/// the marker wherever it appears, not only at the start. A successful read
/// keeps `ok=true`, so a `read_file` of a log that repeats the sentence never
/// adds a name. It drops a name with a control or invisible character, or one
/// that escapes the worktree, the same rule as `diff_paths`, and names each
/// file once.
fn protected_paths_refused_in_events(events: &[serde_json::Value]) -> Vec<String> {
    const MARKER: &str = "protected path write denied: ";
    fn is_edit_tool(name: Option<&str>) -> bool {
        matches!(name, Some("write_file" | "edit_file" | "apply_patch"))
    }
    let mut out: Vec<String> = Vec::new();
    for ev in events {
        let text = if let Some(done) = ev.get("ToolCompleted") {
            if done.get("ok").and_then(serde_json::Value::as_bool) != Some(false)
                || !is_edit_tool(done.get("name").and_then(serde_json::Value::as_str))
            {
                continue;
            }
            done.get("summary").and_then(serde_json::Value::as_str)
        } else if let Some(deny) = ev.get("ToolDenied") {
            if !is_edit_tool(deny.get("name").and_then(serde_json::Value::as_str)) {
                continue;
            }
            deny.get("reason").and_then(serde_json::Value::as_str)
        } else {
            continue;
        };
        let Some(text) = text else {
            continue;
        };
        let Some(idx) = text.find(MARKER) else {
            continue;
        };
        let rel = text[idx + MARKER.len()..].trim();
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

/// Builds the turn note for refused protected-path writes. It names each file
/// once and says Sharbh protects it, so the user learns which file was refused
/// even when the model says something else or nothing. `patch_skipped` adds that
/// the patch apply was skipped, for a write refused at the end that drops the
/// whole patch. An edit-tool refusal leaves the other edits of the turn applied,
/// so it omits that. Each name is quoted with the same rule as other turn notes.
fn protected_paths_note(paths: &[String], patch_skipped: bool) -> String {
    let skipped = if patch_skipped {
        " Patch apply skipped."
    } else {
        ""
    };
    match paths {
        [] => String::new(),
        [one] => format!(
            "\nSharbh protects {}, so the turn did not write it.{skipped}",
            shell_single_quote(one)
        ),
        many => {
            let named: Vec<String> = many.iter().map(|p| shell_single_quote(p)).collect();
            format!(
                "\nSharbh protects these files, so the turn did not write them: {}.{skipped}",
                named.join(", ")
            )
        }
    }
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
    diff: &[u8],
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
        chat_was_compacted, diff_paths, empty_laptop_guidance, halt_limit_note,
        halt_reason_from_events, llm_endpoint_from_state, model_failure_note,
        read_vault_credential, saved_mode_is_offline, transport_detail,
    };
    use std::fs;

    fn rgit(dir: &std::path::Path, args: &[&str]) -> (bool, String) {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map(|o| {
                (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                )
            })
            .unwrap_or((false, String::new()))
    }

    /// Builds a runtime with a real Git workspace and one turn worktree under the
    /// managed worktrees directory, on branch `task/<slug>`, seeded from `HEAD`.
    /// Returns `None` when git is missing, so the test skips.
    fn recovery_fixture(
        slug: &str,
    ) -> Option<(std::path::PathBuf, crate::DaemonRuntime, std::path::PathBuf)> {
        let base = std::env::temp_dir().join(format!("srxd-recover-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&state).ok();
        fs::create_dir_all(&ws).ok();
        if !rgit(&ws, &["init", "-q"]).0 {
            let _ = fs::remove_dir_all(&base);
            return None;
        }
        rgit(&ws, &["config", "user.email", "t@e.x"]);
        rgit(&ws, &["config", "user.name", "t"]);
        fs::write(ws.join("a.txt"), "one\ntwo\n").ok();
        fs::write(ws.join("gone.txt"), "remove me\n").ok();
        fs::write(ws.join("mode.sh"), "echo hi\n").ok();
        rgit(&ws, &["add", "-A"]);
        rgit(&ws, &["commit", "-qm", "base"]);
        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(state, ws.clone()))
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let run = rt.orch.worktrees_dir.join(slug);
        let run_str = run.to_string_lossy().into_owned();
        if !rgit(
            &ws,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                &format!("task/{slug}"),
                &run_str,
                "HEAD",
            ],
        )
        .0
        {
            let _ = fs::remove_dir_all(&base);
            return None;
        }
        Some((base, rt, run))
    }

    fn insert_dead_lease(rt: &crate::DaemonRuntime, path: &std::path::Path) {
        let mut lease = [0u8; 16];
        lease[0] = 0xAB;
        lease[15] = 0xCD;
        let db = rt
            .kernel_db
            .lock()
            .unwrap_or_else(|_| panic!("kernel lock"));
        db.acquire_worktree_lease(
            lease,
            2_000_000_000,
            1,
            &path.to_string_lossy(),
            srx_sys::OsClock::now_ns(&srx_sys::SystemClock),
        )
        .unwrap_or_else(|e| panic!("lease: {e}"));
    }

    fn first_recovered_patch(rt: &crate::DaemonRuntime) -> Option<std::path::PathBuf> {
        let recovered = rt.config.state_dir.join("recovered");
        let rd = fs::read_dir(&recovered).ok()?;
        for bucket in rd.flatten() {
            if let Ok(files) = fs::read_dir(bucket.path()) {
                for f in files.flatten() {
                    if f.path().extension().and_then(|e| e.to_str()) == Some("patch") {
                        return Some(f.path());
                    }
                }
            }
        }
        None
    }

    #[test]
    fn reap_saves_a_crashed_turn_patch_before_it_removes_the_worktree() {
        let Some((base, rt, run)) = recovery_fixture("cuj1-0123456789ab") else {
            return;
        };
        fs::write(run.join("a.txt"), "one\nEDIT\n").ok();
        fs::write(run.join("new.txt"), "brand new\n").ok();
        fs::remove_file(run.join("gone.txt")).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(run.join("mode.sh"), fs::Permissions::from_mode(0o755));
        }
        rgit(&run, &["add", "-A"]);
        rgit(&run, &["commit", "-qm", "agent work"]);
        fs::write(run.join("after.txt"), "uncommitted after commit\n").ok();

        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);

        assert!(!run.exists(), "worktree kept: {}", run.display());
        let patch =
            first_recovered_patch(&rt).unwrap_or_else(|| panic!("no recovered patch was saved"));
        assert!(
            !patch.starts_with(&rt.config.workspace_root),
            "patch inside the user repo: {}",
            patch.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&patch)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600, "patch is not private");
        }

        // Apply the saved patch onto a fresh checkout of the base; compare bytes.
        let check = base.join("check");
        fs::create_dir_all(&check).ok();
        assert!(rgit(&check, &["init", "-q"]).0);
        rgit(&check, &["config", "user.email", "t@e.x"]);
        rgit(&check, &["config", "user.name", "t"]);
        assert!(
            rgit(
                &check,
                &[
                    "fetch",
                    "-q",
                    &rt.config.workspace_root.to_string_lossy(),
                    "HEAD",
                ],
            )
            .0
        );
        assert!(rgit(&check, &["checkout", "-q", "FETCH_HEAD"]).0);
        assert!(
            rgit(&check, &["apply", "--binary", &patch.to_string_lossy()]).0,
            "saved patch did not apply to the base"
        );
        assert_eq!(
            fs::read(check.join("a.txt")).unwrap_or_default(),
            b"one\nEDIT\n"
        );
        assert_eq!(
            fs::read(check.join("new.txt")).unwrap_or_default(),
            b"brand new\n"
        );
        assert_eq!(
            fs::read(check.join("after.txt")).unwrap_or_default(),
            b"uncommitted after commit\n"
        );
        assert!(!check.join("gone.txt").exists(), "delete not captured");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(check.join("mode.sh"))
                .map(|m| m.permissions().mode() & 0o111)
                .unwrap_or(0);
            assert_eq!(m, 0o111, "executable mode not captured");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn orphan_scan_requires_a_successful_lease_query() -> Result<(), Box<dyn std::error::Error>> {
        let Some((base, rt, run)) = recovery_fixture("cuj1-012345abcdef") else {
            return Ok(());
        };
        let lease = super::acquire_lease(&rt, &run.to_string_lossy())
            .ok_or_else(|| std::io::Error::other("lease acquisition failed"))?;
        super::reap_orphan_turn_worktrees(&rt);
        assert!(run.is_dir(), "a live lease protects the worktree");

        let db = rusqlite::Connection::open(rt.config.state_dir.join("srx-kernel.db"))?;
        db.execute_batch("ALTER TABLE worktree_leases RENAME TO unavailable_leases;")?;
        super::reap_orphan_turn_worktrees(&rt);
        assert!(run.is_dir(), "a failed query must preserve the worktree");
        db.execute_batch("ALTER TABLE unavailable_leases RENAME TO worktree_leases;")?;
        drop(db);

        let released = rt
            .kernel_db
            .lock()
            .unwrap_or_else(|_| panic!("kernel lock"))
            .release_worktree_lease(lease, srx_sys::OsClock::now_ns(&srx_sys::SystemClock))
            .unwrap_or_else(|e| panic!("release lease: {e}"));
        assert!(released);
        super::reap_orphan_turn_worktrees(&rt);
        assert!(!run.exists(), "an empty lease list permits cleanup");
        drop(rt);
        fs::remove_dir_all(base)?;
        Ok(())
    }

    #[test]
    fn reap_removes_a_clean_turn_worktree_and_saves_no_patch() {
        let Some((base, rt, run)) = recovery_fixture("cuj1-abcdef012345") else {
            return;
        };
        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);
        assert!(!run.exists(), "clean worktree kept");
        assert!(
            first_recovered_patch(&rt).is_none(),
            "a clean turn saved a patch"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reap_keeps_edits_when_git_cannot_identify_the_worktree() -> std::io::Result<()> {
        let Some((base, rt, run)) = recovery_fixture("cuj1-abc123def456") else {
            return Ok(());
        };
        let draft = run.join("a.txt");
        fs::write(&draft, "unsaved edit\n")?;
        let gitfile = run.join(".git");
        let original = fs::read(&gitfile)?;
        fs::write(&gitfile, "gitdir: missing-git-directory\n")?;
        assert!(!super::is_turn_git_worktree(&run));
        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);
        assert_eq!(fs::read_to_string(&draft)?, "unsaved edit\n");
        assert!(super::kept_marker_present(&rt.config.state_dir, &run));

        // A later start must respect the marker even after Git works again.
        fs::write(&gitfile, original)?;
        assert!(super::is_turn_git_worktree(&run));
        super::reap_worktree_leases(&rt);
        assert_eq!(fs::read_to_string(&draft)?, "unsaved edit\n");
        assert!(first_recovered_patch(&rt).is_none());
        drop(rt);
        fs::remove_dir_all(base)
    }

    #[test]
    fn reap_removes_a_turn_leftover_that_is_not_a_git_worktree() {
        // A non-Git workspace leaves the turn folder as a plain directory. Git can
        // not read it, so there are no recoverable turn edits. The reaper must
        // still remove it, never keep it forever.
        let Some((base, rt, _run)) = recovery_fixture("cuj1-abcdef012345") else {
            return;
        };
        let plain = rt.orch.worktrees_dir.join("cuj1-0123456789ab");
        fs::create_dir_all(&plain).ok();
        fs::write(plain.join("draft.txt"), "uncommitted").ok();
        insert_dead_lease(&rt, &plain);
        super::reap_worktree_leases(&rt);
        assert!(!plain.exists(), "non-git turn leftover must be removed");
        assert!(
            first_recovered_patch(&rt).is_none(),
            "a non-git leftover saved a patch"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reap_patch_leaves_out_an_ignored_file() {
        let Some((base, rt, run)) = recovery_fixture("cuj1-0a1b2c3d4e5f") else {
            return;
        };
        fs::write(run.join(".gitignore"), "ignored.log\n").ok();
        fs::write(run.join("ignored.log"), "SECRET-IGNORED\n").ok();
        fs::write(run.join("a.txt"), "one\nkept-edit\n").ok();
        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);
        let patch =
            first_recovered_patch(&rt).unwrap_or_else(|| panic!("no recovered patch was saved"));
        let bytes = fs::read(&patch).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("a.txt"), "the real edit is missing");
        assert!(
            !text.contains("SECRET-IGNORED"),
            "an ignored file leaked into the patch"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reap_keeps_the_worktree_when_the_patch_cannot_be_saved() {
        let Some((base, rt, run)) = recovery_fixture("cuj1-112233445566") else {
            return;
        };
        fs::write(run.join("a.txt"), "one\nEDIT\n").ok();
        // Block the save: make the recovered directory path a regular file.
        fs::write(rt.config.state_dir.join("recovered"), "x").ok();
        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);
        assert!(run.exists(), "worktree removed despite a failed save");
        assert!(
            run.join("a.txt").exists(),
            "the edits were lost despite a failed save"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_kept_worktree_survives_later_starts_and_recovers_only_once() {
        let Some((base, rt, run)) = recovery_fixture("cuj1-778899aabbcc") else {
            return;
        };
        fs::write(run.join("a.txt"), "one\nEDIT\n").ok();
        // Block every patch save, so the first start takes the Kept path and
        // writes a kept marker in the state folder.
        fs::write(rt.config.state_dir.join("recovered"), "x").ok();
        insert_dead_lease(&rt, &run);
        super::reap_worktree_leases(&rt);
        assert!(run.exists(), "kept worktree removed on the first start");
        let marker = rt
            .config
            .state_dir
            .join("kept-turns")
            .join("cuj1-778899aabbcc");
        assert!(marker.exists(), "no kept marker after the first start");
        // The marker lives in the state folder, not inside the turn folder.
        assert!(
            marker.starts_with(&rt.config.state_dir),
            "the marker is not under the state folder"
        );
        assert!(
            !marker.starts_with(&run),
            "the marker was written inside the turn folder"
        );

        // Unblock the save, then start twice more. A kept turn must not re-enter
        // recovery, so no patch appears and the folder and its edits still stand.
        fs::remove_file(rt.config.state_dir.join("recovered")).ok();
        super::reap_worktree_leases(&rt);
        super::reap_worktree_leases(&rt);
        assert!(run.exists(), "kept worktree removed on a later start");
        assert!(
            run.join("a.txt").exists(),
            "kept edits lost on a later start"
        );
        assert!(
            first_recovered_patch(&rt).is_none(),
            "a kept turn recovered again on a later start"
        );

        // The user clears it by deleting the folder. The next sweep forgets the
        // marker, so the kept-turn marker set does not grow without end.
        let _ = fs::remove_dir_all(&run);
        super::sweep_kept_markers(&rt);
        assert!(
            !marker.exists(),
            "the sweep kept a marker whose folder is gone"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reap_never_touches_a_worktree_outside_the_turn_guard() {
        let Some((base, rt, _run)) = recovery_fixture("cuj1-778899aabbcc") else {
            return;
        };
        let user = rt.orch.worktrees_dir.join("myfeature");
        let user_str = user.to_string_lossy().into_owned();
        assert!(
            rgit(
                &rt.config.workspace_root,
                &["worktree", "add", "-q", &user_str, "HEAD"],
            )
            .0
        );
        fs::write(user.join("user-work.txt"), "precious\n").ok();
        insert_dead_lease(&rt, &user);
        super::reap_worktree_leases(&rt);
        assert!(
            user.join("user-work.txt").exists(),
            "a worktree outside the turn guard was harmed"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn crash_recovery_note_gives_an_apply_command_and_no_delete_command() {
        let note = super::crash_recovery_note(
            std::path::Path::new("/ws"),
            std::path::Path::new("/s/recovered/x/cuj1-0123456789ab.patch"),
            true,
            None,
        );
        assert!(note.contains("not applied"), "{note}");
        assert!(
            note.contains("git -C '/ws' apply '/s/recovered/x/cuj1-0123456789ab.patch'"),
            "{note}"
        );
        assert!(
            !note.to_lowercase().contains("rm "),
            "the note carries a delete command: {note}"
        );
        assert!(!note.contains("worktree remove"), "{note}");
        // When the patch may not apply cleanly, the note says so and still names it.
        let dirty = super::crash_recovery_note(
            std::path::Path::new("/ws"),
            std::path::Path::new("/s/recovered/x/cuj1-0123456789ab.patch"),
            false,
            None,
        );
        assert!(dirty.contains("not apply cleanly"), "{dirty}");
        let guarded = super::crash_recovery_note(
            std::path::Path::new("/ws"),
            std::path::Path::new("/s/p.patch"),
            true,
            Some("protected path: .github/workflows/ci.yml"),
        );
        assert!(
            guarded.contains(".github/workflows/ci.yml") && guarded.contains("Read the patch"),
            "{guarded}"
        );
        assert!(
            dirty.contains("apply '/s/recovered/x/cuj1-0123456789ab.patch'"),
            "{dirty}"
        );
    }

    #[test]
    fn kept_note_names_the_folder_and_carries_no_delete_command() {
        let note = super::kept_note(
            std::path::Path::new("/s/worktrees/cuj1-0123456789ab"),
            "the diff is 99999999 bytes, over the cap",
        );
        assert!(note.contains("not applied"), "{note}");
        assert!(note.contains("/s/worktrees/cuj1-0123456789ab"), "{note}");
        // The note tells the person how to get rid of the folder: delete it.
        assert!(note.to_lowercase().contains("delete"), "{note}");
        // It carries plain guidance, not a shell command to run.
        assert!(
            !note.to_lowercase().contains("rm "),
            "the note carries a delete command: {note}"
        );
        assert!(!note.contains("worktree remove"), "{note}");
    }

    #[test]
    fn model_failure_note_maps_fixed_prefixes_to_short_messages() {
        let key =
            model_failure_note("TransportError { detail: \"permission denied with HTTP 401\" }")
                .unwrap_or_default();
        assert!(key.contains("HTTP 401"), "key: {key}");
        assert!(key.contains("model key"), "key: {key}");

        // A 403 is "forbidden", not a bad key: it must name access, not the key,
        // so the user does not re-check a working key. (RFC 9110; pool logic maps
        // 403 to `403_forbidden`, 401 to `401_unauthorized`.)
        let forbidden =
            model_failure_note("TransportError { detail: \"permission denied with HTTP 403\" }")
                .unwrap_or_default();
        assert!(forbidden.contains("HTTP 403"), "forbidden: {forbidden}");
        assert!(forbidden.contains("access"), "forbidden: {forbidden}");
        assert!(
            !forbidden.contains("Check the model key"),
            "403 must not send the user to re-check the key: {forbidden}"
        );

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

        // A 400 is a rejected request, not a bare transport failure: it must name
        // a next step and must not copy the server body. (HTTP 400 covers an input
        // too long or a wrong model name.)
        let bad_request = model_failure_note(
            "TransportError { detail: \"transport failed: unexpected HTTP status 400: tokens 9000 > 8192\" }",
        )
        .unwrap_or_default();
        assert!(
            bad_request.contains("HTTP 400"),
            "bad_request: {bad_request}"
        );
        assert!(
            bad_request.to_lowercase().contains("shorten"),
            "400 must name a next step: {bad_request}"
        );
        assert!(
            !bad_request.contains("9000") && !bad_request.contains("8192"),
            "400 leaked server body: {bad_request}"
        );

        // A 404 keeps the exact literal that the caller enrichment couples to, so
        // the "model not on the server" message still appends.
        let not_found = model_failure_note(
            "TransportError { detail: \"transport failed: unexpected HTTP status 404\" }",
        )
        .unwrap_or_default();
        assert_eq!(not_found, "The model request failed (HTTP 404).");

        // A context-overflow halt must read as a clear model error with a real
        // next step, not a silent empty turn. The anti-spiral breaker raises
        // `CompactionSpiral`; it is not a `TransportError`, so old code returned
        // None here and the turn finished "empty" with exit 0.
        let spiral = model_failure_note("CompactionSpiral { count: 2 }").unwrap_or_default();
        assert!(
            spiral.contains("longer than the model accepts"),
            "spiral: {spiral}"
        );
        assert!(
            spiral.contains("new chat"),
            "spiral names no real next step: {spiral}"
        );
        // A full chat already survived automatic compaction, so manual `/compact`
        // runs the same algorithm and cannot shrink it below the limit. The note
        // must not promise it as a fix; a new chat is the reliable next step.
        assert!(
            !spiral.contains("/compact"),
            "note promises /compact, which cannot rescue a full chat: {spiral}"
        );
        // Exhausted overflow retries carry a hostile server body; the note must name
        // the same cause and must never echo that body.
        let exhausted = model_failure_note(
            "TransportError { detail: \"overflow retries exhausted: transport failed: unexpected HTTP status 400: SECRETBODY too long\" }",
        )
        .unwrap_or_default();
        assert!(
            exhausted.contains("longer than the model accepts"),
            "exhausted: {exhausted}"
        );
        assert!(
            !exhausted.contains("SECRETBODY"),
            "overflow note leaked the server body: {exhausted}"
        );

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
        // A cut or unreadable tool-call halt is a turn-shape stop, not a
        // model-call failure, so it takes the limit-note path, not this one.
        assert!(model_failure_note("CutToolCall").is_none());
        assert!(model_failure_note("UnreadableToolCall").is_none());
        assert!(transport_detail("Cancelled").is_none());
    }

    #[test]
    fn halt_limit_note_reports_each_limit_and_next_step() {
        // A limit halt must name the cause and how to continue, and it must not
        // read as an empty success. The max_turns reason carries the step count.
        let max = halt_limit_note("reached max_turns (8)").unwrap_or_default();
        assert!(max.contains("step limit"), "max: {max}");
        assert!(max.contains("8 steps"), "max step count: {max}");
        assert!(max.contains("another prompt"), "max next step: {max}");
        assert!(halt_limit_note("LoopThrash { reason: \"x\" }").is_some());
        assert!(halt_limit_note("RoundCapExceeded { max_rounds: 40 }").is_some());
        assert!(halt_limit_note("SpendCapExceeded { spent_micros: 1, cap_micros: 2 }").is_some());
        assert!(halt_limit_note("BreakerTripped { reason: \"x\" }").is_some());
        // A cut or unreadable tool-call halt reads as a clear failed turn, not an
        // empty success. The text matches the agent retry-then-fail wording.
        let cut = halt_limit_note("CutToolCall").unwrap_or_default();
        assert!(cut.contains("cut off"), "cut: {cut}");
        assert!(cut.contains("did not run"), "cut: {cut}");
        let unreadable = halt_limit_note("UnreadableToolCall").unwrap_or_default();
        assert!(
            unreadable.contains("could not be read"),
            "unreadable: {unreadable}"
        );
        assert!(
            unreadable.contains("valid JSON"),
            "unreadable: {unreadable}"
        );
        // A transport halt keeps its own note path, not this one.
        assert!(halt_limit_note("TransportError { detail: \"x\" }").is_none());
        // The note copies no detail from the reason, so no untrusted text leaks.
        let thr = halt_limit_note("LoopThrash { reason: \"SECRET\" }").unwrap_or_default();
        assert!(!thr.contains("SECRET"), "thrash leaked detail: {thr}");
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
    fn chat_was_compacted_reports_only_a_shrinking_pass() {
        // A pass that cut the transcript must read as a real compaction, so the
        // user sees the note. A pass that did not shrink, a growing pass, and an
        // unrelated event must not, so a healthy turn reports a true fact only.
        let shrank = vec![
            serde_json::json!({"TurnStarted": {"turn": 1}}),
            serde_json::json!({"CompactionTriggered": {"turn": 1, "tokens_before": 180000, "tokens_after": 90000}}),
        ];
        assert!(
            chat_was_compacted(&shrank),
            "a shrinking pass must report true"
        );
        let no_shrink = vec![
            serde_json::json!({"CompactionTriggered": {"turn": 1, "tokens_before": 90000, "tokens_after": 90000}}),
        ];
        assert!(
            !chat_was_compacted(&no_shrink),
            "an equal pass must report false"
        );
        let grew = vec![
            serde_json::json!({"CompactionTriggered": {"turn": 1, "tokens_before": 90000, "tokens_after": 95000}}),
        ];
        assert!(
            !chat_was_compacted(&grew),
            "a growing pass must report false"
        );
        let unrelated = vec![serde_json::json!({"Halted": {"turn": 1, "reason": "Cancelled"}})];
        assert!(
            !chat_was_compacted(&unrelated),
            "an unrelated event must report false"
        );
        assert!(!chat_was_compacted(&[]), "no events must report false");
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
    fn btw_inherits_session_offline_flag_but_isolates_controls() {
        let state = std::path::Path::new("state");
        let (session, flag) = super::turn_paths(state, "parent", None);
        let (side, side_flag) = super::turn_paths(state, "parent", Some("one"));
        assert_eq!(flag, state.join("cuj1").join("parent").join("offline"));
        assert_ne!(side, session);
        assert_eq!(side_flag, flag);
        assert_ne!(super::turn_paths(state, "other", Some("one")).1, flag);
        assert_ne!(super::turn_paths(state, "parent", Some("two")).0, side);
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
        let paths = diff_paths(b"+++ b/src/lib.rs\n+++ b/../secret\n+++ b//etc/passwd\n");
        assert_eq!(paths, vec!["src/lib.rs".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_diff_and_session_bucket_fail_closed() {
        assert!(super::deny_protected_diff(b"+++ b/Cargo.toml\n").is_err());
        assert!(super::deny_protected_diff(b"+++ b/src/lib.rs\n").is_ok());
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

    #[test]
    fn protected_paths_in_diff_lists_all_protected_targets_deduped() {
        // A diff touching two protected files and one ordinary file lists only
        // the two protected ones, each once, in first-seen order. The gate
        // deny_protected_diff still errs on the first, so the block is unchanged.
        let diff = b"+++ b/Cargo.toml
--- a/Cargo.toml
+++ b/src/lib.rs
+++ b/.github/workflows/ci.yml
";
        assert_eq!(
            super::protected_paths_in_diff(diff),
            vec![
                "Cargo.toml".to_owned(),
                ".github/workflows/ci.yml".to_owned()
            ]
        );
        assert!(super::deny_protected_diff(diff).is_err());
        assert!(
            super::protected_paths_in_diff(
                b"+++ b/src/lib.rs
"
            )
            .is_empty()
        );
        assert!(
            super::deny_protected_diff(
                b"+++ b/src/lib.rs
"
            )
            .is_ok()
        );
    }

    #[test]
    fn protected_paths_note_names_each_file_and_says_sharbh_protects_it() {
        // One file refused at the end: the note names it, says Sharbh protects
        // it, and that the patch apply was skipped. The user learns the file.
        let one = super::protected_paths_note(&["Cargo.toml".to_owned()], true);
        assert!(one.contains("Sharbh protects"), "one: {one}");
        assert!(one.contains("'Cargo.toml'"), "one: {one}");
        assert!(one.contains("Patch apply skipped"), "one: {one}");
        // Many files: each name appears exactly once.
        let many = super::protected_paths_note(
            &[
                "Cargo.toml".to_owned(),
                ".github/workflows/ci.yml".to_owned(),
            ],
            true,
        );
        assert!(many.contains("'Cargo.toml'"), "many: {many}");
        assert!(many.contains("'.github/workflows/ci.yml'"), "many: {many}");
        assert_eq!(
            many.matches("Cargo.toml").count(),
            1,
            "each file once: {many}"
        );
        // Refused by an edit tool while other edits apply: the same naming, but
        // the note does not say the patch was skipped.
        let kept = super::protected_paths_note(&["Cargo.toml".to_owned()], false);
        assert!(
            kept.contains("Sharbh protects 'Cargo.toml'"),
            "kept: {kept}"
        );
        assert!(!kept.contains("apply skipped"), "kept: {kept}");
        // A name with a space is quoted safely, the same rule as other notes.
        let spaced = super::protected_paths_note(&["plan/a b.md".to_owned()], true);
        assert!(spaced.contains("'plan/a b.md'"), "spaced: {spaced}");
        // No protected path yields no note, in either wording.
        assert!(super::protected_paths_note(&[], true).is_empty());
        assert!(super::protected_paths_note(&[], false).is_empty());
    }

    #[test]
    fn protected_paths_refused_in_events_reads_only_the_denial_marker() {
        // A write_file and an edit_file refusal (ok=false) name the refused
        // file through the fixed marker, once. An apply_patch with many hunks
        // wraps the marker, so the name still reads from inside the summary. A
        // policy denial (ToolDenied) names it too. A write failure without the
        // marker, a successful read (ok=true) that repeats the sentence, and a
        // failed run_command whose output repeats the sentence all add no name,
        // so neither a log a model reads nor a command a model runs can forge a
        // refusal.
        let events = vec![
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"a","name":"write_file",
                "ok":false,"summary":"protected path write denied: Cargo.toml"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"b","name":"edit_file",
                "ok":false,"summary":"protected path write denied: .github/workflows/ci.yml"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"c","name":"apply_patch","ok":false,
                "summary":"multi-hunk patch halted after 0: protected path write denied: plan/x.md"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"c2","name":"write_file",
                "ok":false,"summary":"protected path write denied: Cargo.toml"}}),
            serde_json::json!({"ToolDenied":{"turn":1,"id":"d","name":"write_file",
                "reason":"protected path write denied: .git/config"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"e","name":"write_file",
                "ok":false,"summary":"some other write error"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"f","name":"read_file",
                "ok":true,"summary":"protected path write denied: secret.txt"}}),
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"g","name":"run_command",
                "ok":false,"summary":"exit 1: protected path write denied: forged.txt"}}),
        ];
        assert_eq!(
            super::protected_paths_refused_in_events(&events),
            vec![
                "Cargo.toml".to_owned(),
                ".github/workflows/ci.yml".to_owned(),
                "plan/x.md".to_owned(),
                ".git/config".to_owned(),
            ]
        );
        // A marker path with a control character is dropped, the same rule as
        // diff_paths, so it never reaches a shell-quoted note.
        let bad = vec![
            serde_json::json!({"ToolCompleted":{"turn":1,"id":"x","ok":false,
            "name":"write_file","summary":"protected path write denied: a\nb"}}),
        ];
        assert!(super::protected_paths_refused_in_events(&bad).is_empty());
        assert!(super::protected_paths_refused_in_events(&[]).is_empty());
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
            state, ws, session, "deadbeef", 100, &rels, b"", keys,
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
    fn cloud_provider_routing_and_default_model_resolution_cover_all_harvested_providers() {
        let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
        let expected = [
            (0, "openai", "api.openai.com", "/v1/chat/completions"),
            (1, "anthropic", "api.anthropic.com", "/v1/messages"),
            (
                2,
                "gemini",
                "generativelanguage.googleapis.com",
                "/v1beta/openai/chat/completions",
            ),
            (
                3,
                "gemini",
                "generativelanguage.googleapis.com",
                "/v1beta/openai/chat/completions",
            ),
            (4, "openrouter", "openrouter.ai", "/api/v1/chat/completions"),
            (
                5,
                "huggingface",
                "router.huggingface.co",
                "/v1/chat/completions",
            ),
            (
                6,
                "huggingface",
                "router.huggingface.co",
                "/v1/chat/completions",
            ),
        ];
        for (idx, provider, host, path) in expected {
            let key = keys.get(idx).copied().unwrap_or("");
            let spec = super::provider_route(key);
            assert!(spec.is_some(), "missing route for {key}");
            if let Some(spec) = spec {
                assert_eq!(spec.provider, provider);
                assert_eq!(spec.host, host);
                assert_eq!(spec.request_path, path);
            }
        }

        assert_eq!(super::provider_env_for_name("gemini"), keys.get(2).copied());
        assert_eq!(
            super::provider_env_for_name("openrouter"),
            keys.get(4).copied()
        );
        assert_eq!(
            super::provider_env_for_name("huggingface"),
            keys.get(5).copied()
        );

        assert_eq!(
            super::infer_provider_from_model_id("gemini-2.5-flash"),
            Some("gemini")
        );
        assert_eq!(
            super::infer_provider_from_model_id("google/gemini-2.5-pro"),
            Some("gemini")
        );
        assert_eq!(
            super::infer_provider_from_model_id("openrouter/deepseek/deepseek-r1"),
            Some("openrouter")
        );
        assert_eq!(
            super::infer_provider_from_model_id("deepseek/deepseek-r1"),
            Some("openrouter")
        );
        assert_eq!(
            super::infer_provider_from_model_id("Qwen/Qwen2.5-Coder-32B-Instruct:together"),
            Some("huggingface")
        );

        assert_eq!(
            super::resolve_cloud_model_for_provider("anthropic", super::LOCAL_DEFAULT_MODEL_ID),
            (
                "claude-sonnet-4-5".to_owned(),
                Some("claude-sonnet-4-5".to_owned())
            )
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("openai", "local-default"),
            ("gpt-4.1".to_owned(), Some("gpt-4.1".to_owned()))
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("gemini", "google/gemini-2.5-flash"),
            (
                "gemini-2.5-flash".to_owned(),
                Some("gemini-2.5-flash".to_owned())
            )
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider(
                "openrouter",
                "openrouter/anthropic/claude-sonnet-4.5"
            ),
            (
                "anthropic/claude-sonnet-4.5".to_owned(),
                Some("anthropic/claude-sonnet-4.5".to_owned())
            )
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("huggingface", "hf/meta-llama/Llama-3:novita"),
            (
                "meta-llama/Llama-3:novita".to_owned(),
                Some("meta-llama/Llama-3:novita".to_owned())
            )
        );

        let dir =
            std::env::temp_dir().join(format!("srxd-cuj1-providers-{}", uuid::Uuid::now_v7()));
        let vault = dir.join("byok");
        fs::create_dir_all(&vault).ok();
        for (idx, model, expected_provider) in [
            (2, "gemini-2.5-flash", "gemini"),
            (3, "google/gemini-2.5-pro", "gemini"),
            (4, "openrouter/deepseek/deepseek-r1", "openrouter"),
            (5, "Qwen/Qwen2.5-Coder-32B-Instruct:together", "huggingface"),
        ] {
            if let Some(env_key) = keys.get(idx).copied() {
                let cred_file = vault.join(env_key);
                fs::write(&cred_file, "test-key-value-12345").ok();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600)).ok();
                }
                let loaded = super::read_vault_credential_for_model(&dir, model);
                assert_eq!(loaded.as_ref().map(|c| c.provider), Some(expected_provider));
                let _ = fs::remove_file(&cred_file);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn undo_records_both_rename_paths_and_ignores_hunk_text() -> std::io::Result<()> {
        let diff = br#"diff --git "a/caf\303\251.txt" b/new name.txt
similarity index 100%
rename from "caf\303\251.txt"
rename to new name.txt
diff --git a/my b/script b/my b/script
old mode 100644
new mode 100755
diff --git a/note b/note
--- a/note
+++ b/note
@@ -1 +1 @@
--- a/unrelated
+++ b/Cargo.toml
"#;
        let (paths, complete) = super::parse_diff_paths(diff);
        assert!(complete);
        assert_eq!(paths, ["café.txt", "new name.txt", "my b/script", "note"]);
        assert!(super::deny_protected_diff(diff).is_ok());
        assert!(super::deny_protected_diff(b"rename to Cargo.toml\n").is_err());
        assert!(!super::parse_diff_paths(b"+++ \"b/invalid\\377\"\n").1);

        let base = std::env::temp_dir().join(format!("srxd-rename-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws)?;
        fs::write(ws.join("café.txt"), "original")?;
        let keys = test_restore_keys();
        crate::restore::save_encrypted_restore_point(
            &state,
            &ws,
            "rename",
            "abc",
            42,
            &paths[..2],
            diff,
            &keys,
        )
        .unwrap_or_else(|e| panic!("save: {e}"));
        fs::rename(ws.join("café.txt"), ws.join("new name.txt"))?;
        super::undo_restore_point(&state, &ws, "rename-42", &keys)
            .unwrap_or_else(|e| panic!("undo: {e}"));
        assert_eq!(fs::read_to_string(ws.join("café.txt"))?, "original");
        assert!(!ws.join("new name.txt").exists());
        fs::remove_dir_all(base)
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
        let paths = diff_paths(diff.as_bytes());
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
            &state,
            &ws,
            "sess-u",
            "deadbeef",
            42,
            &paths,
            diff.as_bytes(),
            &keys,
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
    fn non_utf8_note_names_files_and_keeps_worktree() {
        // A non-UTF-8 turn must surface a true, actionable note, not the raw
        // srx-verify read error. It names the changed files, keeps the worktree
        // and, only when the saved patch still applies, prints a recovery line.
        let changed = vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()];
        let wt = std::path::Path::new("/state/worktrees/cuj1-abc");
        let ws = std::path::Path::new("/home/user/proj");
        let pd = std::path::Path::new("/state/cuj1/sess/patch.diff");
        let with = super::non_utf8_apply_skipped_note(&changed, wt, ws, pd, true);
        assert!(with.contains("The changes were not applied"));
        assert!(with.contains("'src/a.rs'") && with.contains("'src/b.rs'"));
        assert!(with.contains("removes that worktree when it next starts"));
        assert!(with.contains("They were not checked."));
        assert!(with.contains("git -C '/home/user/proj' apply '/state/cuj1/sess/patch.diff'"));
        assert!(!with.contains("invalid utf-8") && !with.contains("read --diff"));
        let without = super::non_utf8_apply_skipped_note(&changed, wt, ws, pd, false);
        assert!(!without.contains("git -C"));
        assert!(without.contains("'/state/worktrees/cuj1-abc'"));
        let one = super::non_utf8_apply_skipped_note(&["latin.txt".to_owned()], wt, ws, pd, false);
        assert!(one.contains("'latin.txt' is not UTF-8 text."));
    }

    #[test]
    fn diff_paths_reads_bytes_the_same_as_text() {
        // diff_paths now takes bytes. For the diffs it used to read as text it must
        // return the same paths: a multi-file diff, CRLF line ends, a /dev/null
        // side, and the same rejection of an empty, absolute, or dot-dot path.
        let diff = b"--- a/src/a.rs\r\n+++ b/src/a.rs\r\n@@ -1 +1 @@\r\n-x\r\n+y\r\n\
--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1 @@\n+z\n\
--- a/../escape\n+++ /dev/null\n";
        assert_eq!(
            super::diff_paths(diff),
            vec!["src/a.rs".to_owned(), "src/new.rs".to_owned()]
        );
    }

    #[test]
    fn non_utf8_text_turn_applies_byte_exact() {
        // A turn that edits a file whose bytes are not UTF-8 (Latin-1) must produce
        // a diff that srxd keeps and applies, reproducing the exact bytes. Old code
        // read the diff as text, so git output that was not UTF-8 dropped the whole
        // turn and saved nothing.
        let base = std::env::temp_dir().join(format!("srxd-latin1-{}", uuid::Uuid::now_v7()));
        let work = base.join("work");
        let fresh = base.join("fresh");
        fs::create_dir_all(&work).ok();
        let git = |dir: &std::path::Path, args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !git(&work, &["init", "-q"]) {
            let _ = fs::remove_dir_all(&base);
            return; // git is not available; skip
        }
        git(&work, &["config", "user.email", "t@e.x"]);
        git(&work, &["config", "user.name", "t"]);
        git(&work, &["config", "commit.gpgsign", "false"]);
        // "caf", 0xE9 (Latin-1 e-acute, not valid UTF-8), " one\n".
        let before = [0x63u8, 0x61, 0x66, 0xE9, 0x20, 0x6F, 0x6E, 0x65, 0x0A];
        let after = [0x63u8, 0x61, 0x66, 0xE9, 0x20, 0x74, 0x77, 0x6F, 0x0A];
        fs::write(work.join("latin.txt"), before).ok();
        git(&work, &["add", "-A"]);
        git(&work, &["commit", "-qm", "base"]);
        fs::write(work.join("latin.txt"), after).ok();
        let diff = super::turn_applied_diff(&work, None)
            .unwrap_or_else(|| panic!("the turn diff must be produced, not dropped"));
        assert!(
            diff.iter().any(|b| !b.is_ascii_whitespace()),
            "the diff must not be empty"
        );
        assert!(
            super::diff_paths(&diff).iter().any(|p| p == "latin.txt"),
            "the changed path must be seen"
        );
        if !git(
            &base,
            &[
                "clone",
                "-q",
                work.to_string_lossy().as_ref(),
                fresh.to_string_lossy().as_ref(),
            ],
        ) {
            let _ = fs::remove_dir_all(&base);
            panic!("local clone failed");
        }
        super::apply_diff(&fresh, &diff).unwrap_or_else(|e| panic!("apply must succeed: {e}"));
        assert_eq!(
            fs::read(fresh.join("latin.txt")).unwrap_or_default(),
            after,
            "the applied bytes must match exactly"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn turn_mode_requires_a_committed_workspace_root_for_edits() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("srxd-scope-{}", uuid::Uuid::now_v7()));
        let sub = root.join("src");
        fs::create_dir_all(&sub)?;
        let mode = super::turn_mode_for_workspace;
        assert_eq!(mode(&root, "Build"), ("Explore", true));
        assert_eq!(mode(&root, "Plan"), ("Plan", false));
        assert_eq!(mode(&root, "Explore"), ("Explore", false));
        assert!(rgit(&root, &["init", "-q"]).0);
        assert_eq!(mode(&root, "Build"), ("Explore", true));
        assert!(rgit(&root, &["config", "user.name", "Test"]).0);
        assert!(rgit(&root, &["config", "user.email", "test@example.com"]).0);
        assert!(rgit(&root, &["commit", "--allow-empty", "-qm", "base"]).0);
        assert_eq!(mode(&root, "Build"), ("Build", false));
        assert_eq!(mode(&sub, "Build"), ("Explore", true));
        assert_eq!(mode(&sub, "General"), ("Explore", true));
        fs::remove_dir_all(root)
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
    fn empty_turn_summary_names_readonly_mode_and_the_build_switch() {
        let deny = |reason: &str| {
            serde_json::json!({
                "ToolDenied": { "turn": 0, "id": "c1", "name": "write_file", "reason": reason }
            })
        };
        // A Plan-mode write refusal names Plan mode and the Build-mode switch.
        let plan = super::empty_turn_summary("Plan", &[deny("inv-9-plan-explore-readonly")]);
        assert!(plan.contains("Plan mode is read-only"), "{plan}");
        assert!(plan.contains("Build mode"), "{plan}");
        // Explore mode names Explore mode.
        let explore = super::empty_turn_summary("Explore", &[deny("inv-9-plan-explore-readonly")]);
        assert!(explore.contains("Explore mode is read-only"), "{explore}");
        // A read-only turn with no write refusal keeps the generic line.
        let generic = "The agent turn finished with empty text.";
        assert_eq!(super::empty_turn_summary("Plan", &[]), generic);
        // Build mode keeps the generic line even with the refusal event present.
        assert_eq!(
            super::empty_turn_summary("Build", &[deny("inv-9-plan-explore-readonly")]),
            generic
        );
        // A different deny reason in read-only mode keeps the generic line.
        assert_eq!(
            super::empty_turn_summary("Plan", &[deny("manual_autonomy_requires_approval")]),
            generic
        );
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
    fn cuj1_publish_tool_events_emits_start_output_done_and_handles_partial_lines() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-tools-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let rt =
            crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(dir.clone(), dir.clone()))
                .unwrap_or_else(|e| panic!("runtime: {e}"));
        let events_path = dir.join("events.jsonl");
        let mut shown = 0usize;

        let line1 = "{\"kind\":\"tool_start\",\"turn\":1,\"call_id\":\"c1\",\"name\":\"read\",\"args_preview\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}\n";
        let partial = "{\"kind\":\"tool_done\",\"turn\":1,\"call_id\":\"c1\"";
        fs::write(&events_path, format!("{line1}{partial}")).ok();
        super::publish_tool_events(&rt, "sess-1", "turn-2", &events_path, &mut shown);
        assert_eq!(shown, line1.len());

        let secret = format!("sk-ant-{}", "z".repeat(28));
        let line2 = format!("{partial},\"name\":\"read\",\"ok\":true,\"summary\":\"ok read\"}}\n");
        let line3 = format!(
            "{{\"kind\":\"tool_denied\",\"turn\":1,\"call_id\":\"c2\",\"name\":\"exec\",\"reason\":\"bad\\u202E {secret}\"}}\n"
        );
        fs::write(&events_path, format!("{line1}{line2}{line3}")).ok();
        super::publish_tool_events(&rt, "sess-1", "turn-2", &events_path, &mut shown);
        assert_eq!(shown, line1.len() + line2.len() + line3.len());

        let (backlog, _rx, _resync) = rt.subscribe_daemon_events(0, &["chat".to_owned()]);
        let mut kinds = Vec::new();
        for frame in backlog {
            if let Ok(ev) = serde_json::from_str::<srx_proto::ChatStreamEvent>(&frame.payload_json)
            {
                assert_eq!(ev.session_id, "sess-1");
                assert_eq!(ev.turn_id, "turn-2");
                match ev.kind {
                    srx_proto::ChatStreamEventKind::ToolCallStart {
                        call_id,
                        name,
                        args_preview,
                    } => kinds.push(format!("start:{call_id}:{name}:{args_preview}")),
                    srx_proto::ChatStreamEventKind::ToolCallOutput {
                        call_id,
                        inline_output,
                        ..
                    } => {
                        let body = inline_output.unwrap_or_default();
                        assert!(!body.contains(&secret));
                        assert!(!body.contains('\u{202E}'));
                        kinds.push(format!("out:{call_id}:{body}"));
                    }
                    srx_proto::ChatStreamEventKind::ToolCallDone { call_id, ok } => {
                        kinds.push(format!("done:{call_id}:{ok}"));
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(kinds.len(), 5);
        assert_eq!(kinds[0], "start:c1:read:{\"path\":\"a.rs\"}");
        assert_eq!(kinds[1], "out:c1:ok read");
        assert_eq!(kinds[2], "done:c1:true");
        assert!(kinds[3].starts_with("out:c2:denied: bad "));
        assert_eq!(kinds[4], "done:c2:false");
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
        rt.cuj1_save_restore_point(&sess.session_id, &ws_b_canon, diff.as_bytes())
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
    fn applied_diff_excludes_untouched_smudged_file_and_keeps_edit() {
        // Regression: a Git LFS file is a small pointer in the index and HEAD but
        // holds the real smudged bytes in the copy-on-write turn worktree. A normal
        // edit to a different file must not drag the untouched binary into the patch
        // (that made `git apply` fail at random and dropped the user's real edit), and
        // must not hash the big bytes into the shared object store. The finalize step
        // now stages everything except the untouched baseline paths.
        let base = std::env::temp_dir().join(format!("srxd-lfsbase-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(base.join("art")).ok();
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
        git(&["config", "user.email", "t@e.x"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        // Committed state: a small pointer-sized blob and a text file.
        fs::write(
            base.join("art/p.bin"),
            b"version https://git-lfs.github.com/spec/v1\n",
        )
        .ok();
        fs::write(base.join("notes.txt"), "one\ntwo\n    a - b\n").ok();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        // Simulate the CoW seed: the worktree holds the real (smudged) bytes while the
        // index and HEAD still hold the small committed blob.
        fs::write(base.join("art/p.bin"), vec![0x42u8; 300_000]).ok();
        // Baseline captured before the agent runs.
        let Some(baseline) = super::turn_baseline(&base) else {
            let _ = fs::remove_dir_all(&base);
            panic!("baseline listing should succeed");
        };
        assert!(
            baseline.contains_key("art/p.bin"),
            "baseline should record the pre-existing smudge difference: {baseline:?}"
        );
        // The agent edits only the text file.
        fs::write(base.join("notes.txt"), "one\ntwo\n    a + b\n").ok();
        // Historical behaviour (stage all, diff vs HEAD) leaks the untouched binary.
        git(&["read-tree", "HEAD"]);
        let old =
            String::from_utf8_lossy(&super::turn_applied_diff(&base, None).unwrap_or_default())
                .into_owned();
        assert!(
            old.contains("art/p.bin"),
            "pre-fix diff should include the untouched smudged file: {old}"
        );
        // Fixed behaviour excludes the untouched file and keeps the real edit.
        git(&["read-tree", "HEAD"]);
        let new = String::from_utf8_lossy(
            &super::turn_applied_diff(&base, Some(&baseline)).unwrap_or_default(),
        )
        .into_owned();
        assert!(
            !new.contains("art/p.bin"),
            "fixed diff must not include the untouched file: {new}"
        );
        assert!(
            new.contains("notes.txt"),
            "fixed diff must include the real edit: {new}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn applied_diff_always_keeps_a_seed_path_the_agent_changed() {
        // A path that already differed from HEAD at the seed must stay in the patch
        // whenever the agent changed it, by content, by mode, by type, or by a
        // deletion. Only a byte-for-byte, mode-for-mode, type-for-type match is left
        // out. Each scenario rebuilds a fresh repository so the states do not mix.
        let scenario = |label: &str, mutate: &dyn Fn(&std::path::Path)| -> Option<String> {
            let base =
                std::env::temp_dir().join(format!("srxd-keep-{label}-{}", uuid::Uuid::now_v7()));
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
                return None; // git is not available; skip
            }
            git(&["config", "user.email", "t@e.x"]);
            git(&["config", "user.name", "t"]);
            git(&["config", "commit.gpgsign", "false"]);
            fs::write(
                base.join("a.bin"),
                b"version https://git-lfs.github.com/spec/v1\n",
            )
            .ok();
            fs::write(base.join("keep.txt"), "x\n").ok();
            git(&["add", "-A"]);
            git(&["commit", "-qm", "base"]);
            // Seed: the worktree holds the real smudged bytes; the index holds the
            // small committed pointer.
            fs::write(base.join("a.bin"), vec![0x11u8; 200_000]).ok();
            git(&["read-tree", "HEAD"]);
            let Some(baseline) = super::turn_baseline(&base) else {
                let _ = fs::remove_dir_all(&base);
                return None;
            };
            assert!(
                baseline.contains_key("a.bin"),
                "baseline should record the seeded difference"
            );
            mutate(&base.join("a.bin"));
            git(&["read-tree", "HEAD"]);
            let diff = super::turn_applied_diff(&base, Some(&baseline));
            let _ = fs::remove_dir_all(&base);
            diff.map(|d| String::from_utf8_lossy(&d).into_owned())
        };
        // Content change with a different size.
        if let Some(diff) = scenario("content", &|p| {
            let _ = fs::write(p, vec![0x22u8; 250_000]);
        }) {
            assert!(
                diff.contains("a.bin"),
                "content change must be kept: {diff}"
            );
        }
        // Deletion.
        if let Some(diff) = scenario("delete", &|p| {
            let _ = fs::remove_file(p);
        }) {
            assert!(diff.contains("a.bin"), "deletion must be kept: {diff}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Mode-only change, same bytes.
            if let Some(diff) = scenario("mode", &|p| {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            }) {
                assert!(diff.contains("a.bin"), "mode change must be kept: {diff}");
            }
            // Replaced by a symlink.
            if let Some(diff) = scenario("symlink", &|p| {
                let _ = fs::remove_file(p);
                let _ = std::os::unix::fs::symlink("keep.txt", p);
            }) {
                assert!(
                    diff.contains("a.bin"),
                    "type change to a symlink must be kept: {diff}"
                );
            }
        }
    }

    #[test]
    fn applied_diff_matches_literal_names_with_glob_and_colon() {
        // The kept paths are matched literally. A name with a space, a quote, a
        // glob character, or a leading colon must be staged as itself, so a changed
        // file is kept and an untouched one is left out, without glob expansion.
        let base = std::env::temp_dir().join(format!("srxd-literal-{}", uuid::Uuid::now_v7()));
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
        git(&["config", "user.email", "t@e.x"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        let names = [
            "a b.bin",
            "q'q.bin",
            "star*.bin",
            "star-one.bin",
            "br[ack].bin",
            ":colon.bin",
        ];
        for name in names {
            fs::write(
                base.join(name),
                b"version https://git-lfs.github.com/spec/v1\n",
            )
            .ok();
        }
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        // Seed: every file holds the real smudged bytes.
        for name in names {
            fs::write(base.join(name), vec![0x11u8; 200_000]).ok();
        }
        git(&["read-tree", "HEAD"]);
        let Some(baseline) = super::turn_baseline(&base) else {
            let _ = fs::remove_dir_all(&base);
            panic!("baseline listing should succeed");
        };
        // A wildcard must not select a second file. A leading colon must
        // not trigger a retry that stages the entire seed.
        for name in ["br[ack].bin", "star*.bin", ":colon.bin"] {
            fs::write(base.join(name), b"changed").unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(git(&["read-tree", "HEAD"]));
            let diff = super::turn_applied_diff(&base, Some(&baseline));
            assert!(diff.is_some_and(|bytes| !bytes.is_empty()), "{name}");
            let staged = super::git_output(&base, &["diff", "--cached", "--name-only", "-z"]);
            assert_eq!(staged, Some(format!("{name}\0")));
            fs::write(base.join(name), vec![0x11u8; 200_000])
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selective_stage_keeps_edits_if_git_returns_a_non_utf8_path() -> std::io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let base = std::env::temp_dir().join(format!("srxd-select-{}", uuid::Uuid::now_v7()));
        let repo = init_batch_ad_git_repo(&base, "repo");
        fs::write(repo.join("a.txt"), "seed")?;
        let baseline =
            super::turn_baseline(&repo).ok_or_else(|| std::io::Error::other("cannot read seed"))?;
        let new_file = repo.join(std::ffi::OsStr::from_bytes(b"new-\xff"));
        fs::write(&new_file, "edit")?;
        assert!(super::turn_applied_diff(&repo, Some(&baseline)).is_none());
        assert_eq!(fs::read_to_string(new_file)?, "edit");
        fs::remove_dir_all(base)
    }

    #[test]
    fn applied_diff_other_files_byte_identical_to_historical() {
        // With one seeded-smudge file left out, every other file's diff must be
        // byte-for-byte what the historical `add -A; diff --cached` produced: an
        // edit, a new file, a deletion, a rename, and a mode change.
        let base = std::env::temp_dir().join(format!("srxd-ident-{}", uuid::Uuid::now_v7()));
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
        git(&["config", "user.email", "t@e.x"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        git(&["config", "diff.renames", "true"]);
        fs::write(
            base.join("smudge.bin"),
            b"version https://git-lfs.github.com/spec/v1\n",
        )
        .ok();
        fs::write(base.join("edit.txt"), "v1\n").ok();
        fs::write(base.join("del.txt"), "bye\n").ok();
        fs::write(base.join("ren_old.txt"), "stable rename body\n").ok();
        fs::write(base.join("mode.sh"), "#!/bin/sh\necho hi\n").ok();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        // Seed: the smudge file holds the real bytes; the index holds the pointer.
        fs::write(base.join("smudge.bin"), vec![0x11u8; 200_000]).ok();
        git(&["read-tree", "HEAD"]);
        let Some(baseline) = super::turn_baseline(&base) else {
            let _ = fs::remove_dir_all(&base);
            panic!("baseline listing should succeed");
        };
        // The agent's changes: edit, new, delete, rename, mode.
        fs::write(base.join("edit.txt"), "v2\n").ok();
        fs::write(base.join("new.txt"), "fresh\n").ok();
        let _ = fs::remove_file(base.join("del.txt"));
        let _ = fs::rename(base.join("ren_old.txt"), base.join("ren_new.txt"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(base.join("mode.sh"), fs::Permissions::from_mode(0o755));
        }
        git(&["read-tree", "HEAD"]);
        let historical =
            String::from_utf8_lossy(&super::turn_applied_diff(&base, None).unwrap_or_default())
                .into_owned();
        git(&["read-tree", "HEAD"]);
        let fixed = String::from_utf8_lossy(
            &super::turn_applied_diff(&base, Some(&baseline)).unwrap_or_default(),
        )
        .into_owned();
        let sections = |diff: &str| -> std::collections::BTreeMap<String, String> {
            let mut map = std::collections::BTreeMap::new();
            let mut key: Option<String> = None;
            let mut body = String::new();
            for line in diff.lines() {
                if line.starts_with("diff --git ") {
                    if let Some(k) = key.take() {
                        map.insert(k, std::mem::take(&mut body));
                    }
                    key = Some(line.to_owned());
                }
                if key.is_some() {
                    body.push_str(line);
                    body.push('\n');
                }
            }
            if let Some(k) = key.take() {
                map.insert(k, body);
            }
            map
        };
        let h = sections(&historical);
        let n = sections(&fixed);
        assert!(
            h.keys().any(|k| k.contains("smudge.bin")),
            "historical must include the smudge file: {historical}"
        );
        assert!(
            !n.keys().any(|k| k.contains("smudge.bin")),
            "fixed must exclude the smudge file: {fixed}"
        );
        for (key, body) in &n {
            assert_eq!(
                h.get(key),
                Some(body),
                "section must be byte-identical to historical: {key}"
            );
        }
        for key in h.keys().filter(|k| !k.contains("smudge.bin")) {
            assert!(
                n.contains_key(key),
                "fixed is missing a historical section: {key}"
            );
        }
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
        let req3 = write_req(3, "echo lingering");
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
        let _ = fs::remove_file(&req3);

        // 4. allow_for_session note propagates to res-4.json.
        let req4 = write_req(4, "echo scoped");
        bridge.poll(&rt, "sess-1", "turn-1");
        let list = rt
            .orch
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        let rec4 = list
            .iter()
            .find(|r| r.status == "pending")
            .cloned()
            .unwrap_or_else(|| panic!("missing pending rec4"));
        rt.orch
            .approval_decide(&srx_proto::ApprovalDecideReq {
                approval_id: rec4.id.clone(),
                allow: true,
                actor: "tester".to_owned(),
                note: Some("allow_for_session".to_owned()),
                payload_blake3: rec4.payload_blake3,
            })
            .unwrap_or_else(|e| panic!("decide allow_for_session: {e}"));
        bridge.poll(&rt, "sess-1", "turn-1");
        let res4 = fs::read_to_string(bridge.dir().join("res-4.json"))
            .unwrap_or_else(|e| panic!("read res-4: {e}"));
        assert!(
            res4.contains("\"allow_for_session\""),
            "unexpected res-4: {res4}"
        );
        let _ = fs::remove_file(&req4);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn is_turn_worktree_matches_only_a_cuj1_nonce_under_the_worktrees_dir() {
        let dir = std::path::Path::new("/state/worktrees");
        // A real turn slug: the prefix and exactly twelve hexadecimal digits.
        assert!(super::is_turn_worktree(dir, &dir.join("cuj1-0123456789ab")));
        // A user worktree with a similar name is left alone.
        assert!(!super::is_turn_worktree(dir, &dir.join("cuj1-feature")));
        assert!(!super::is_turn_worktree(dir, &dir.join("myfeature")));
        // Orchestration and fork slugs never match.
        assert!(!super::is_turn_worktree(dir, &dir.join("th-0123abcd")));
        assert!(!super::is_turn_worktree(dir, &dir.join("fork-0123abcd")));
        // A wrong nonce length or a non-hex character never matches.
        assert!(!super::is_turn_worktree(dir, &dir.join("cuj1-0123456789a")));
        assert!(!super::is_turn_worktree(
            dir,
            &dir.join("cuj1-0123456789abc")
        ));
        assert!(!super::is_turn_worktree(
            dir,
            &dir.join("cuj1-0123456789ag")
        ));
        // A nested or outside path never matches.
        assert!(!super::is_turn_worktree(
            dir,
            std::path::Path::new("/state/worktrees/sub/cuj1-0123456789ab"),
        ));
        assert!(!super::is_turn_worktree(
            dir,
            std::path::Path::new("/other/cuj1-0123456789ab"),
        ));
    }

    #[test]
    fn unlink_turn_git_worktree_removes_the_registration_branch_and_directory() {
        let base = std::env::temp_dir().join(format!("srxd-unlink-{}", uuid::Uuid::now_v7()));
        let repo = base.join("repo");
        let worktrees = base.join("worktrees");
        fs::create_dir_all(&repo).ok();
        fs::create_dir_all(&worktrees).ok();
        let git = |dir: &std::path::Path, args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .map(|o| {
                    (
                        o.status.success(),
                        String::from_utf8_lossy(&o.stdout).into_owned(),
                    )
                })
                .unwrap_or((false, String::new()))
        };
        if !git(&repo, &["init", "-q"]).0 {
            let _ = fs::remove_dir_all(&base);
            return; // git is not available; skip
        }
        fs::write(repo.join("a.txt"), "hello\n").ok();
        git(&repo, &["add", "a.txt"]);
        if !git(
            &repo,
            &[
                "-c",
                "user.email=t@e",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        )
        .0
        {
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let turn = worktrees.join("cuj1-0123456789ab");
        let turn_str = turn.to_string_lossy().into_owned();
        assert!(
            git(
                &repo,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    "task/cuj1-0123456789ab",
                    "--",
                    turn_str.as_str(),
                    "HEAD",
                ],
            )
            .0,
            "worktree add failed",
        );
        assert!(turn.is_dir(), "turn worktree should exist");
        assert!(
            git(&repo, &["worktree", "list"])
                .1
                .contains("cuj1-0123456789ab"),
            "registration missing before",
        );
        assert!(
            git(&repo, &["branch", "--list", "task/cuj1-0123456789ab"])
                .1
                .contains("task/cuj1-0123456789ab"),
            "branch missing before",
        );

        super::unlink_turn_git_worktree(&repo, &turn);

        assert!(!turn.exists(), "turn directory should be gone");
        assert!(
            !git(&repo, &["worktree", "list"])
                .1
                .contains("cuj1-0123456789ab"),
            "registration leaked",
        );
        assert!(
            git(&repo, &["branch", "--list", "task/cuj1-0123456789ab"])
                .1
                .trim()
                .is_empty(),
            "branch leaked",
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unlink_turn_git_worktree_removes_locked_worktree_and_branch() {
        let base =
            std::env::temp_dir().join(format!("srxd-unlink-locked-{}", uuid::Uuid::now_v7()));
        let repo = base.join("repo");
        let worktrees = base.join("worktrees");
        fs::create_dir_all(&repo).ok();
        fs::create_dir_all(&worktrees).ok();
        let git = |cwd: &std::path::Path, args: &[&str]| -> (bool, String) {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(args)
                .current_dir(cwd)
                .output();
            match out {
                Ok(o) => (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                ),
                Err(_) => (false, String::new()),
            }
        };
        assert!(git(&repo, &["init", "-b", "main"]).0);
        assert!(git(&repo, &["config", "user.name", "Test"]).0);
        assert!(git(&repo, &["config", "user.email", "test@example.com"]).0);
        fs::write(repo.join("a.txt"), "one\n").ok();
        assert!(git(&repo, &["add", "a.txt"]).0);
        assert!(git(&repo, &["commit", "-m", "init"]).0);
        let turn = worktrees.join("cuj1-abcdef012345");
        let turn_str = turn.to_string_lossy().into_owned();
        assert!(
            git(
                &repo,
                &[
                    "worktree",
                    "add",
                    "-b",
                    "task/cuj1-abcdef012345",
                    "--",
                    turn_str.as_str(),
                    "HEAD",
                ],
            )
            .0
        );
        assert!(git(&repo, &["worktree", "lock", "--", turn_str.as_str()]).0);

        super::unlink_turn_git_worktree(&repo, &turn);

        assert!(!turn.exists(), "locked turn directory should be gone");
        assert!(
            !git(&repo, &["worktree", "list"])
                .1
                .contains("cuj1-abcdef012345"),
            "locked registration leaked",
        );
        assert!(
            git(&repo, &["branch", "--list", "task/cuj1-abcdef012345"])
                .1
                .trim()
                .is_empty(),
            "locked branch leaked",
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unlink_turn_git_worktree_refuses_a_symlink_path() {
        let base = std::env::temp_dir().join(format!("srxd-unlink-sym-{}", uuid::Uuid::now_v7()));
        let worktrees = base.join("worktrees");
        let real = base.join("real-data");
        fs::create_dir_all(&worktrees).ok();
        fs::create_dir_all(&real).ok();
        fs::write(real.join("keep.txt"), "keep\n").ok();
        let link = worktrees.join("cuj1-0123456789ab");
        std::os::unix::fs::symlink(&real, &link).ok();
        // The repo root is irrelevant: the symlink check returns first.
        super::unlink_turn_git_worktree(&base, &link);
        assert!(
            link.symlink_metadata().is_ok(),
            "symlink should be untouched"
        );
        assert!(real.join("keep.txt").is_file(), "symlink target must stay");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_cloud_credential_for_turn_ranks_pool_honors_model_and_applies_session_overrides() {
        let base = std::env::temp_dir().join(format!("srxd-cred-pool-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let st = base.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(st, ws))
            .unwrap_or_else(|e| panic!("open runtime: {e}"));
        let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);

        let anth_id = srx_proto::canonical_account_id("anthropic", "work");
        let anth_fp = srx_proto::account_fingerprint(anth_id);
        let oai_id = srx_proto::canonical_account_id("openai", "work");

        // Quarantined anthropic must be skipped in favor of healthy openai (no alphabetical bias).
        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                anth_id,
                "anthropic",
                "work",
                "keychain:sharbh/anth-work",
                "quarantined",
                Some("403_forbidden"),
                3,
                0,
                None,
                1,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("sync anth: {e}"));
            db.sync_llm_account(
                oai_id,
                "openai",
                "work",
                "keychain:sharbh/oai-work",
                "healthy",
                None,
                0,
                0,
                None,
                1,
                now_ns.saturating_sub(1_000_000),
            )
            .unwrap_or_else(|e| panic!("sync oai: {e}"));
        }
        let picked = super::read_cloud_credential_for_turn(&rt, "sess-1", "default-model", true)
            .unwrap_or_else(|| panic!("expected healthy openai credential"));
        assert_eq!(picked.protocol, "openai");
        assert_eq!(picked.slot(), "keychain://sharbh/oai-work");

        // Recover anthropic with older updated_ns than openai: generic picks openai,
        // claude-* picks anthropic, gpt-* picks openai.
        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                anth_id,
                "anthropic",
                "work",
                "keychain:sharbh/anth-work",
                "healthy",
                None,
                0,
                0,
                None,
                1,
                now_ns.saturating_sub(5_000_000),
            )
            .unwrap_or_else(|e| panic!("recover anth: {e}"));
        }
        let generic = super::read_cloud_credential_for_turn(&rt, "sess-2", "sharbh-default", true)
            .unwrap_or_else(|| panic!("expected openai for generic"));
        assert_eq!(generic.protocol, "openai");
        let claude = super::read_cloud_credential_for_turn(&rt, "sess-2", "claude-sonnet-4", true)
            .unwrap_or_else(|| panic!("expected anthropic for claude"));
        assert_eq!(claude.protocol, "anthropic");
        let gpt = super::read_cloud_credential_for_turn(&rt, "sess-2", "gpt-5", true)
            .unwrap_or_else(|| panic!("expected openai for gpt"));
        assert_eq!(gpt.protocol, "openai");

        // pin_thread persists across turns and honors a draining account.
        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.set_llm_account_draining(anth_id, true, now_ns)
                .unwrap_or_else(|e| panic!("drain anth: {e}"));
        }
        rt.set_session_account_override(
            "sess-pin".to_owned(),
            "anthropic".to_owned(),
            anth_fp.clone(),
            false,
        );
        for _ in 0..2 {
            let pinned = super::read_cloud_credential_for_turn(&rt, "sess-pin", "gpt-5", true)
                .unwrap_or_else(|| panic!("expected pinned draining anthropic"));
            assert_eq!(pinned.protocol, "anthropic");
            assert_eq!(pinned.slot(), "keychain://sharbh/anth-work");
        }

        // next_turn applies once when consume_one_shot=true, then reverts to model/global ranking.
        rt.set_session_account_override(
            "sess-once".to_owned(),
            "anthropic".to_owned(),
            anth_fp,
            true,
        );
        let first_turn = super::read_cloud_credential_for_turn(&rt, "sess-once", "gpt-5", true)
            .unwrap_or_else(|| panic!("expected one-shot anthropic"));
        assert_eq!(first_turn.protocol, "anthropic");
        let second_turn = super::read_cloud_credential_for_turn(&rt, "sess-once", "gpt-5", true)
            .unwrap_or_else(|| panic!("expected fallback openai"));
        assert_eq!(second_turn.protocol, "openai");

        // Quarantined pinned account falls back safely; elapsed cooldown recovers.
        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                anth_id,
                "anthropic",
                "work",
                "keychain:sharbh/anth-work",
                "quarantined",
                Some("403_forbidden"),
                3,
                0,
                None,
                1,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("quarantine anth: {e}"));
        }
        let fb = super::read_cloud_credential_for_turn(&rt, "sess-pin", "claude-sonnet-4", true)
            .unwrap_or_else(|| panic!("expected fallback to openai"));
        assert_eq!(fb.protocol, "openai");

        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                oai_id,
                "openai",
                "work",
                "keychain:sharbh/oai-work",
                "cooldown",
                Some("429_rate_limit"),
                1,
                0,
                Some(now_ns.saturating_sub(1_000_000)),
                1,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("expired cd oai: {e}"));
        }
        let recovered = super::read_cloud_credential_for_turn(&rt, "sess-rec", "gpt-5", true)
            .unwrap_or_else(|| panic!("expected elapsed cooldown openai to recover"));
        assert_eq!(recovered.protocol, "openai");
        assert_eq!(recovered.slot(), "keychain://sharbh/oai-work");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn classify_cuj1_cloud_fault_maps_pool_faults_and_ignores_transient_or_spoofed_errors() {
        let cd = super::classify_cuj1_cloud_fault(
            "TransportError { detail: \"rate limited with retry delay 15000 ms\" }",
        )
        .unwrap_or_else(|| panic!("expected 429 fault"));
        assert_eq!(cd.status, "cooldown");
        assert_eq!(cd.reason_code, "429_rate_limit");
        assert_eq!(cd.cooldown_ms, Some(15_000));

        // Zero or tiny delay clamps to 5s minimum (or 60s default for 0).
        let cd_zero = super::classify_cuj1_cloud_fault(
            "TransportError { detail: \"rate limited with retry delay 0 ms\" }",
        )
        .unwrap_or_else(|| panic!("expected 429 zero delay fault"));
        assert_eq!(cd_zero.cooldown_ms, Some(60_000));

        let cd_tiny = super::classify_cuj1_cloud_fault(
            "TransportError { detail: \"rate limited with retry delay 500 ms\" }",
        )
        .unwrap_or_else(|| panic!("expected 429 tiny delay fault"));
        assert_eq!(cd_tiny.cooldown_ms, Some(5_000));

        let unauth = super::classify_cuj1_cloud_fault(
            "TransportError { detail: \"permission denied with HTTP 401\" }",
        )
        .unwrap_or_else(|| panic!("expected 401 fault"));
        assert_eq!(unauth.status, "auth_expired");
        assert_eq!(unauth.reason_code, "401_unauthorized");
        assert_eq!(unauth.cooldown_ms, None);

        let forbid = super::classify_cuj1_cloud_fault(
            "TransportError { detail: \"permission denied with HTTP 403\" }",
        )
        .unwrap_or_else(|| panic!("expected 403 fault"));
        assert_eq!(forbid.status, "quarantined");
        assert_eq!(forbid.reason_code, "403_forbidden");

        let bill =
            super::classify_cuj1_cloud_fault("TransportError { detail: \"billing cap reached\" }")
                .unwrap_or_else(|| panic!("expected billing fault"));
        assert_eq!(bill.status, "quarantined");
        assert_eq!(bill.reason_code, "402_billing_cap");

        // Transient 5xx, timeouts, non-transport halts, and hostile spoofed bodies do not fault the account.
        for ignored in [
            "TransportError { detail: \"transport failed: unexpected HTTP status 503\" }",
            "TransportError { detail: \"transport failed: connect timed out\" }",
            "TransportError { detail: \"permission denied with HTTP 404\" }",
            "TransportError { detail: \"transport failed: permission denied with HTTP 403\" }",
            "RoundCapExceeded",
        ] {
            assert_eq!(super::classify_cuj1_cloud_fault(ignored), None, "{ignored}");
        }
    }

    #[test]
    fn record_cuj1_cloud_fault_persists_429_401_403_billing_and_rotates_to_backup_account() {
        let base = std::env::temp_dir().join(format!("srxd-fault-rot-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let st = base.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(st, ws))
            .unwrap_or_else(|e| panic!("open runtime: {e}"));
        let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);

        let primary_id = srx_proto::canonical_account_id("openai", "primary");
        let backup_id = srx_proto::canonical_account_id("openai", "backup");
        let backup_fp = srx_proto::account_fingerprint(backup_id);

        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                primary_id,
                "openai",
                "primary",
                "keychain:sharbh/openai-primary",
                "healthy",
                None,
                0,
                0,
                None,
                1,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("sync primary: {e}"));
            db.sync_llm_account(
                backup_id,
                "openai",
                "backup",
                "keychain:sharbh/openai-backup",
                "healthy",
                None,
                0,
                0,
                None,
                1,
                now_ns.saturating_sub(1_000_000),
            )
            .unwrap_or_else(|e| panic!("sync backup: {e}"));
        }

        let rev_before = rt.quota_revision.load(std::sync::atomic::Ordering::Acquire);
        assert!(super::record_cuj1_cloud_fault(
            &rt,
            primary_id,
            "TransportError { detail: \"rate limited with retry delay 15000 ms\" }",
        ));
        assert!(rt.quota_revision.load(std::sync::atomic::Ordering::Acquire) > rev_before);
        let qsum = rt
            .handle_quota_summary()
            .unwrap_or_else(|e| panic!("quota summary: {e}"));
        assert_eq!(qsum.active_account_fp.as_deref(), Some(backup_fp.as_str()));
        let next_cred = super::read_cloud_credential_for_turn(&rt, "sess-rot", "gpt-5", true)
            .unwrap_or_else(|| panic!("expected rotation to backup"));
        assert_eq!(next_cred.slot(), "keychain://sharbh/openai-backup");
        assert_eq!(next_cred.account_id, Some(backup_id));

        assert!(super::record_cuj1_cloud_fault(
            &rt,
            backup_id,
            "TransportError { detail: \"permission denied with HTTP 401\" }",
        ));
        let pstat = rt
            .handle_pool_status()
            .unwrap_or_else(|e| panic!("pool status: {e}"));
        let backup_row = pstat
            .accounts
            .iter()
            .find(|a| a.account_fp == backup_fp)
            .unwrap_or_else(|| panic!("missing backup row"));
        assert_eq!(backup_row.status, "auth_expired");
        assert_eq!(backup_row.reason_code.as_deref(), Some("401_unauthorized"));

        assert!(super::record_cuj1_cloud_fault(
            &rt,
            primary_id,
            "TransportError { detail: \"permission denied with HTTP 403\" }",
        ));
        let pstat2 = rt
            .handle_pool_status()
            .unwrap_or_else(|e| panic!("pool status 2: {e}"));
        let primary_fp = srx_proto::account_fingerprint(primary_id);
        let primary_row = pstat2
            .accounts
            .iter()
            .find(|a| a.account_fp == primary_fp)
            .unwrap_or_else(|| panic!("missing primary row"));
        assert_eq!(primary_row.status, "quarantined");
        assert_eq!(primary_row.reason_code.as_deref(), Some("403_forbidden"));

        assert!(super::record_cuj1_cloud_fault(
            &rt,
            backup_id,
            "TransportError { detail: \"billing cap reached\" }",
        ));
        let pstat3 = rt
            .handle_pool_status()
            .unwrap_or_else(|e| panic!("pool status 3: {e}"));
        let backup_row2 = pstat3
            .accounts
            .iter()
            .find(|a| a.account_fp == backup_fp)
            .unwrap_or_else(|| panic!("missing backup row 2"));
        assert_eq!(backup_row2.status, "quarantined");
        assert_eq!(backup_row2.reason_code.as_deref(), Some("402_billing_cap"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn record_cuj1_cloud_success_clears_elapsed_cooldown_and_skips_clean_rows() {
        let base = std::env::temp_dir().join(format!("srxd-cloud-ok-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let st = base.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(st, ws))
            .unwrap_or_else(|e| panic!("open runtime: {e}"));
        let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);
        let aid = srx_proto::canonical_account_id("openai", "recover");

        {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.sync_llm_account(
                aid,
                "openai",
                "recover",
                "keychain:sharbh/openai-recover",
                "cooldown",
                Some("429_rate_limit"),
                1,
                0,
                Some(now_ns.saturating_sub(1_000_000)),
                1,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("sync recover: {e}"));
        }

        let rev_before = rt.quota_revision.load(std::sync::atomic::Ordering::Acquire);
        assert!(super::record_cuj1_cloud_success(&rt, aid));
        let rev_after = rt.quota_revision.load(std::sync::atomic::Ordering::Acquire);
        assert!(rev_after > rev_before);

        let hydrated = {
            let db = rt
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
            db.list_llm_pool_hydration()
                .unwrap_or_else(|e| panic!("hydrate: {e}"))
        };
        let row = hydrated
            .iter()
            .find(|r| r.account_id == aid)
            .unwrap_or_else(|| panic!("missing recover row"));
        assert_eq!(row.status, "healthy");
        assert_eq!(row.consecutive_faults, 0);
        assert_eq!(row.reason_code, None);
        assert_eq!(row.cooldown_until_ns, None);

        // Second clean call is a no-op with zero revision bump.
        assert!(!super::record_cuj1_cloud_success(&rt, aid));
        assert_eq!(
            rt.quota_revision.load(std::sync::atomic::Ordering::Acquire),
            rev_after
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_cloud_model_for_provider_handles_unicode_without_panicking() {
        assert_eq!(
            super::resolve_cloud_model_for_provider("openai", "gpt-12éx"),
            ("gpt-12éx".to_owned(), None)
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("openai", "OpenAI/gpt-4é"),
            ("gpt-4é".to_owned(), Some("gpt-4é".to_owned()))
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("huggingface", "HF/modél"),
            ("modél".to_owned(), Some("modél".to_owned()))
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("gemini", "GoOgLe/gém"),
            ("gém".to_owned(), Some("gém".to_owned()))
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("anthropic", "Anthropic/claudé"),
            ("claudé".to_owned(), Some("claudé".to_owned()))
        );
        assert_eq!(
            super::resolve_cloud_model_for_provider("openrouter", "OpenRouter/a/bé"),
            ("a/bé".to_owned(), Some("a/bé".to_owned()))
        );
        for (provider, model) in [
            ("anthropic", "claude-3-é"),
            ("gemini", "geminí"),
            ("openrouter", "a/b/c/d/é"),
            ("huggingface", "hë"),
            ("openai", "o1"),
            ("openai", "é"),
            ("huggingface", "hf/"),
            ("openai", "openai/   "),
        ] {
            assert_eq!(
                super::resolve_cloud_model_for_provider(provider, model),
                (model.to_owned(), None),
                "provider={provider} model={model}"
            );
        }
    }

    fn init_batch_ad_git_repo(base: &std::path::Path, name: &str) -> std::path::PathBuf {
        let repo = base.join(name);
        fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let run = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init", "-q"]);
        fs::write(repo.join("a.txt"), "initial-a\n").unwrap_or_else(|e| panic!("write a: {e}"));
        fs::write(repo.join("b.txt"), "initial-b\n").unwrap_or_else(|e| panic!("write b: {e}"));
        run(&["add", "-A"]);
        run(&["commit", "-q", "--no-gpg-sign", "-m", "init"]);
        repo
    }

    #[test]
    fn turn_applied_diff_propagates_git_add_failure_on_empty_and_partial_index() {
        let base = std::env::temp_dir().join(format!(
            "srxd-batch-ad-stage-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let repo = init_batch_ad_git_repo(&base, "repo");
        let index_lock = repo.join(".git/index.lock");

        // Empty index + failing `git add -A` must return None (never Some([])).
        fs::write(repo.join("a.txt"), "edited-a\n").unwrap_or_else(|e| panic!("edit a: {e}"));
        fs::write(&index_lock, b"locked").unwrap_or_else(|e| panic!("lock: {e}"));
        assert!(super::turn_applied_diff(&repo, None).is_none());

        // Partial index + failing `git add -A` must return None and leave edits intact.
        let _ = fs::remove_file(&index_lock);
        let stage_a = std::process::Command::new("git")
            .args(["add", "a.txt"])
            .current_dir(&repo)
            .status()
            .unwrap_or_else(|e| panic!("git add a: {e}"));
        assert!(stage_a.success());
        fs::write(repo.join("b.txt"), "edited-b\n").unwrap_or_else(|e| panic!("edit b: {e}"));
        fs::write(&index_lock, b"locked").unwrap_or_else(|e| panic!("lock2: {e}"));
        assert!(super::turn_applied_diff(&repo, None).is_none());
        assert_eq!(
            fs::read_to_string(repo.join("a.txt")).unwrap_or_default(),
            "edited-a\n"
        );
        assert_eq!(
            fs::read_to_string(repo.join("b.txt")).unwrap_or_default(),
            "edited-b\n"
        );

        // Once unlocked, both edited files appear in the staged diff.
        let _ = fs::remove_file(&index_lock);
        let Some(diff) = super::turn_applied_diff(&repo, None) else {
            panic!("expected diff after unlocking index");
        };
        let diff_str = String::from_utf8_lossy(&diff);
        assert!(diff_str.contains("a.txt"), "missing a.txt: {diff_str}");
        assert!(diff_str.contains("b.txt"), "missing b.txt: {diff_str}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn secondary_worktree_guard_preserves_edits_until_marked_disposable() {
        let base = std::env::temp_dir().join(format!(
            "srxd-batch-ad-secwt-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let repo_b = init_batch_ad_git_repo(&base, "repo-b");
        let wt_keep = base.join("wt-keep");
        let wt_done = base.join("wt-done");
        for wt in [&wt_keep, &wt_done] {
            let wt_str = wt.to_string_lossy().into_owned();
            let status = std::process::Command::new("git")
                .args(["worktree", "add", "--detach", &wt_str])
                .current_dir(&repo_b)
                .status()
                .unwrap_or_else(|e| panic!("worktree add: {e}"));
            assert!(status.success(), "worktree add failed for {wt_str}");
        }

        // Non-disposable guard (failed diff / failed verify / failed apply) preserves edits.
        fs::write(wt_keep.join("a.txt"), "unsaved-edit\n")
            .unwrap_or_else(|e| panic!("write keep: {e}"));
        {
            let _keep =
                super::SecondaryWorktreeGuard::keep_until_verified(repo_b.clone(), wt_keep.clone());
        }
        assert!(
            wt_keep.is_dir(),
            "secondary worktree must stay for recovery"
        );
        assert_eq!(
            fs::read_to_string(wt_keep.join("a.txt")).unwrap_or_default(),
            "unsaved-edit\n"
        );

        // Disposable guard (verified apply / empty diff) removes secondary worktree on drop.
        {
            let mut done =
                super::SecondaryWorktreeGuard::keep_until_verified(repo_b.clone(), wt_done.clone());
            done.mark_disposable();
        }
        assert!(
            !wt_done.exists(),
            "disposable secondary worktree must be removed"
        );

        // Explicit removal cleans up after recovery.
        super::SecondaryWorktreeGuard::remove_now(&repo_b, &wt_keep);
        assert!(!wt_keep.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recover_stale_turns_on_startup_resets_active_bucket_appends_note_and_expires_approvals() {
        let base = std::env::temp_dir().join(format!(
            "srxd-batch-ae-recover-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));

        let sid_str;
        let dead_approval_id;
        {
            let rt = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(
                state.clone(),
                ws.clone(),
            ))
            .unwrap_or_else(|e| panic!("open rt1: {e}"));
            let sess = rt
                .handle_chat_session_create(&srx_proto::ChatSessionCreateReq {
                    repo_id: None,
                    title: Some("Crash Recovery".to_owned()),
                    agent_mode: Some("Build".to_owned()),
                    ..srx_proto::ChatSessionCreateReq::default()
                })
                .unwrap_or_else(|e| panic!("create session: {e}"));
            sid_str = sess.session_id.clone();
            let sid = *uuid::Uuid::parse_str(&sid_str)
                .unwrap_or_else(|e| panic!("parse sid: {e}"))
                .as_bytes();
            let user_cas = rt
                .write_chat_cas(&crate::opencode::StoredNodePayload {
                    role: "user".to_owned(),
                    content: "Please fix bug".to_owned(),
                    model_id: None,
                    reasoning: None,
                })
                .unwrap_or_else(|e| panic!("write user cas: {e}"));
            let user_nid = *uuid::Uuid::now_v7().as_bytes();
            {
                let db = rt
                    .kernel_db
                    .lock()
                    .unwrap_or_else(|e| panic!("lock kernel_db: {e}"));
                db.append_session_node(user_nid, sid, None, 0, 3, false, user_cas, 1)
                    .unwrap_or_else(|e| panic!("append user node: {e}"));
            }
            let sess_dir = state.join("cuj1").join(&sid_str);
            let ap_dir = sess_dir.join("approvals");
            fs::create_dir_all(&ap_dir).unwrap_or_else(|e| panic!("mkdir approvals: {e}"));
            fs::write(sess_dir.join("bucket"), "active")
                .unwrap_or_else(|e| panic!("write bucket: {e}"));
            fs::write(ap_dir.join("req-1.json"), b"{}")
                .unwrap_or_else(|e| panic!("write req-1: {e}"));
            let rec = rt
                .orch
                .approval_create_bound(
                    Some(&sid_str),
                    Some("turn-1"),
                    "write .srx/blobs/x",
                    "fs:write",
                    None,
                    Some("Reversible"),
                )
                .unwrap_or_else(|e| panic!("create approval: {e}"));
            dead_approval_id = rec.id;
        }

        // Reopen triggers `recover_stale_turns_on_startup`.
        let rt2 = crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws))
            .unwrap_or_else(|e| panic!("open rt2: {e}"));
        assert_eq!(
            super::session_action_bucket(&state, &sid_str, false),
            "failed"
        );
        let sid = *uuid::Uuid::parse_str(&sid_str)
            .unwrap_or_else(|e| panic!("parse sid2: {e}"))
            .as_bytes();
        let nodes = {
            let db = rt2
                .kernel_db
                .lock()
                .unwrap_or_else(|e| panic!("lock kernel_db2: {e}"));
            db.list_session_nodes(sid)
                .unwrap_or_else(|e| panic!("list nodes: {e}"))
        };
        assert_eq!(nodes.len(), 2);
        assert_eq!(
            rt2.read_chat_cas(&nodes[0].payload_cas).content,
            "Please fix bug"
        );
        assert!(
            rt2.read_chat_cas(&nodes[1].payload_cas)
                .content
                .contains("Turn interrupted")
        );
        let (status, note) = rt2
            .orch
            .approval_status_and_note(&dead_approval_id)
            .unwrap_or_else(|e| panic!("status_and_note: {e}"))
            .unwrap_or_else(|| panic!("missing approval row"));
        assert_eq!(status, "denied");
        assert!(
            note.as_deref().is_some_and(|n| n.contains("expired")),
            "unexpected note: {note:?}"
        );
        let res1 = fs::read_to_string(
            state
                .join("cuj1")
                .join(&sid_str)
                .join("approvals/res-1.json"),
        )
        .unwrap_or_default();
        assert!(res1.contains("\"deny\""), "unexpected res-1: {res1}");

        // Live RPC reject_if_dead_turn_approval expires a turn-bound approval with no live turn.
        let orphan = rt2
            .orch
            .approval_create_bound(
                Some(&sid_str),
                Some("turn-99"),
                "write file",
                "fs:write",
                None,
                Some("Reversible"),
            )
            .unwrap_or_else(|e| panic!("create orphan approval: {e}"));
        let err = rt2.reject_if_dead_turn_approval(&orphan.id);
        assert!(matches!(err, Err(crate::DaemonError::BadRequest(_))));
        let (orphan_status, _) = rt2
            .orch
            .approval_status_and_note(&orphan.id)
            .unwrap_or_else(|e| panic!("orphan status: {e}"))
            .unwrap_or_else(|| panic!("missing orphan row"));
        assert_eq!(orphan_status, "denied");

        drop(rt2);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cloud_model_and_cloud_mode_prefer_cloud_over_saved_local_endpoint() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-cloud-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::write(
            dir.join("llm-endpoint.toml"),
            "host = \"127.0.0.1\"\nport = 11434\nprotocol = \"openai\"\n",
        )
        .unwrap_or_else(|e| panic!("write endpoint: {e}"));

        assert!(super::is_explicit_cloud_model_id("claude-sonnet-4"));
        assert!(super::is_explicit_cloud_model_id("gpt-4.1"));
        assert!(super::is_explicit_cloud_model_id("openrouter/deepseek/r1"));
        assert!(!super::is_explicit_cloud_model_id("qwen2.5-coder:14b"));
        assert!(!super::is_explicit_cloud_model_id("local-default"));
        assert!(!super::is_explicit_cloud_model_id("sharbh-local-default"));

        assert!(!super::saved_mode_is_cloud(&dir));
        assert!(super::should_try_cloud_before_saved_local(
            false,
            &dir,
            "claude-sonnet-4"
        ));
        assert!(!super::should_try_cloud_before_saved_local(
            true,
            &dir,
            "claude-sonnet-4"
        ));
        assert!(!super::should_try_cloud_before_saved_local(
            false,
            &dir,
            "qwen2.5-coder:14b"
        ));

        fs::write(dir.join("onboarding-mode.toml"), "mode = \"cloud\"\n")
            .unwrap_or_else(|e| panic!("write mode: {e}"));
        assert!(super::saved_mode_is_cloud(&dir));
        assert!(super::should_try_cloud_before_saved_local(
            false,
            &dir,
            "local-default"
        ));
        assert!(!super::should_try_cloud_before_saved_local(
            true,
            &dir,
            "local-default"
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_session_workspace_honors_bound_worktree_and_fails_closed_when_missing() {
        let base =
            std::env::temp_dir().join(format!("srxd-cuj1-wt-bound-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws = base.join("ws");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&state).ok();
        fs::create_dir_all(&ws).ok();

        let rt =
            crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws.clone()))
                .unwrap_or_else(|e| panic!("runtime: {e}"));
        let wt = rt
            .orch
            .worktree_create(&srx_proto::WorktreeCreateReq {
                slug: "wt-bound".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let wt_canon = fs::canonicalize(&wt.path).unwrap_or_else(|e| panic!("canon wt: {e}"));

        let sess = rt
            .handle_chat_session_create(&srx_proto::ChatSessionCreateReq {
                repo_id: Some(ws.to_string_lossy().into_owned()),
                worktree_id: Some(wt.id.clone()),
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("create session: {e}"));

        assert_eq!(rt.resolve_session_workspace(&sess.session_id), wt_canon);
        assert_eq!(
            rt.resolve_session_workspace_strict(&sess.session_id)
                .unwrap_or_else(|e| panic!("strict resolve: {e}")),
            wt_canon
        );

        rt.orch
            .worktree_remove(&srx_proto::WorktreeRemoveReq {
                id: wt.id.clone(),
                force: true,
            })
            .unwrap_or_else(|e| panic!("worktree_remove: {e}"));

        // Must fail closed instead of silently falling back to the primary workspace.
        assert!(
            rt.resolve_session_workspace_strict(&sess.session_id)
                .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
