//! Interactive crossterm/Ratatui terminal event loop used by the unified `srx` binary.

use crate::app::{
    ApprovalDecisionOption, DiffReviewController, DiffScopeMode, LayoutMode, SlashCommandResult,
    SubmitAction, TuiApp,
};
use crate::daemon::DaemonBridge;
use crate::render::render_app;
use crate::report::ReportField;
use crate::theme::detect_runtime_theme_with_options;
use crate::workspace::{DEFAULT_TUI_VIEW_LINES, read_tui_file_window, search_tui_workspace};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use srx_kernel::PathRedactionContext;
use srx_kit::fonts::{default_sidecar_font_dirs, resolve_desktop_font_profile};
use srx_policy::LinearSecretMatcher;
use srx_proto::{ReportKind, ReportSymptomKind, SwarmEventSubscribeRequest};
use std::env;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

fn session_action_bucket(state_dir: &Path, rec: &srx_proto::ChatSessionRecord) -> &'static str {
    if rec.tainted {
        return "blocked";
    }
    let path = state_dir.join("cuj1").join(&rec.session_id).join("bucket");
    match srx_sys::read_regular_file_capped(&path, 4096, "cuj1-bucket")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .as_deref()
        .map(str::trim)
    {
        Some("active") => "active",
        Some("failed") => "failed",
        Some("blocked") => "blocked",
        _ => "ready",
    }
}

fn canonical_tui_repo_id(workspace_root: Option<&Path>) -> Option<String> {
    workspace_root
        .and_then(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.parent().is_some())
        .map(|p| p.to_string_lossy().into_owned())
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts a crossterm [`KeyEvent`] into a [`srx_editor::ModalKey`] for Vim/Helix dispatch.
fn crossterm_key_to_modal_key(key: &KeyEvent) -> Option<srx_editor::ModalKey> {
    let key_text = match key.code {
        KeyCode::Esc => "Escape".to_owned(),
        KeyCode::Enter => "Enter".to_owned(),
        KeyCode::Backspace => "Backspace".to_owned(),
        KeyCode::Delete => "Delete".to_owned(),
        KeyCode::Tab => "Tab".to_owned(),
        KeyCode::Left => "ArrowLeft".to_owned(),
        KeyCode::Right => "ArrowRight".to_owned(),
        KeyCode::Up => "ArrowUp".to_owned(),
        KeyCode::Down => "ArrowDown".to_owned(),
        KeyCode::Home => "Home".to_owned(),
        KeyCode::End => "End".to_owned(),
        KeyCode::Char(c) if !c.is_control() && !crate::app::is_bidi_control(c) => c.to_string(),
        _ => return None,
    };
    Some(srx_editor::ModalKey {
        key: key_text,
        ctrl: key.modifiers.contains(KeyModifiers::CONTROL),
        alt: key.modifiers.contains(KeyModifiers::ALT),
        shift: key.modifiers.contains(KeyModifiers::SHIFT),
    })
}

/// Profile string for the per-workspace hot-exit journal of the TUI editor.
fn tui_editor_hot_exit_profile(workspace_root: Option<&Path>) -> String {
    match canonical_tui_repo_id(workspace_root) {
        Some(repo) => format!("tui-editor:{repo}"),
        None => "tui-editor:default".to_owned(),
    }
}

/// Per-workspace hot-exit directory for the TUI editor under the daemon state dir.
///
/// The directory isolates each workspace, because `restore_hot_exit` reads the
/// first journal entry without matching the profile hash. Two projects must not
/// share one directory.
fn tui_editor_hot_exit_dir(state_dir: &Path, workspace_root: Option<&Path>) -> PathBuf {
    let bucket = srx_kit::profile_hash_8hex(&tui_editor_hot_exit_profile(workspace_root));
    state_dir.join("hotexit").join("tui-editor").join(bucket)
}

fn lock_tui_journal(dir: &Path) -> Option<srx_sys::AdvisoryFileLock> {
    use srx_sys::FileLock as _;
    srx_sys::ensure_private_dir(dir, "TUI hot exit").ok()?;
    let lock = srx_sys::AdvisoryFileLock::new();
    let path = dir.join("manifest.lock");
    let deadline = Instant::now() + Duration::from_secs(1);
    while !lock.try_lock_exclusive(path.to_str()?).ok()? {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Some(lock)
}

/// Return true when the editor can quit without a journal error.
fn persist_tui_editor_hot_exit(
    editor: &crate::editor::TuiEditorState,
    hot_exit_dir: &Path,
    profile: &str,
    now_unix_ms: u64,
    seen_at_start: Option<&[u8]>,
) -> bool {
    let Ok(new) = editor.hot_exit_entry(now_unix_ms) else {
        return false;
    };
    let seen = seen_at_start
        .and_then(|raw| srx_kit::decode_manifest(raw).ok())
        .and_then(|manifest| manifest.entries.into_iter().next());
    if new.is_none() && seen.is_none() {
        return true;
    }
    let Some(_lock) = lock_tui_journal(hot_exit_dir) else {
        return false;
    };
    let Ok(current) = srx_kit::read_manifest_or_quarantine(hot_exit_dir, now_unix_ms / 1000) else {
        return false;
    };
    let hash = srx_kit::profile_hash_8hex(profile);
    let mut manifest = current.unwrap_or_else(|| srx_kit::HotExitManifest {
        schema_version: srx_kit::HOT_EXIT_SCHEMA_VERSION,
        profile_hash: hash.clone(),
        entries: Vec::new(),
    });
    if manifest.profile_hash != hash {
        return false;
    }
    // Restore opens the first entry. Only release the exact version we read.
    if let Some(old) = seen
        && let Some(index) = manifest.entries.iter().position(|entry| *entry == old)
    {
        manifest.entries.remove(index);
    } else if new.is_none() {
        return true;
    }
    if let Some(entry) = new {
        manifest.entries.push(entry);
    }
    if manifest.entries.is_empty() {
        return srx_sys::remove_regular_file_nofollow(
            &hot_exit_dir.join("manifest.bin"),
            "TUI hot exit",
        )
        .is_ok();
    }
    srx_kit::write_manifest_atomic(
        hot_exit_dir,
        &manifest,
        srx_kit::HOT_EXIT_MAX_BUFFER_COMPACT_BYTES,
    )
    .is_ok()
}

/// Reads the raw hot-exit journal, to see later whether another app replaced it.
fn read_tui_editor_journal(hot_exit_dir: &Path) -> Option<Vec<u8>> {
    srx_sys::read_regular_file_capped(
        &hot_exit_dir.join("manifest.bin"),
        srx_kit::HOT_EXIT_MAX_TOTAL_BYTES as u64 + 1024 * 1024,
        "tui hot exit journal",
    )
    .ok()
}

/// Returns the newest chat of `repo_id`, or the newest chat of all when no repository is known.
fn newest_repo_chat(
    rows: &[srx_proto::ChatSessionRecord],
    repo_id: Option<&str>,
) -> Option<String> {
    match repo_id {
        Some(repo) => rows.iter().find(|row| row.repo_id == repo),
        None => rows.first(),
    }
    .map(|row| row.session_id.clone())
}

/// Returns the mode for a stored chat that the app takes up. A read-only stored mode
/// counts. A mode that the user selected before the first message stays, so a stored
/// `Build` cannot undo a selected `Plan`.
fn mode_of_resumed_chat(selected: &str, stored: String) -> String {
    if stored == "Plan" || stored == "Explore" {
        stored
    } else {
        selected.to_owned()
    }
}

fn start_live_chat(
    app: &mut TuiApp,
    bridge: &DaemonBridge,
    workspace_root: Option<&Path>,
    prompt: &str,
) {
    start_live_chat_with_retry(app, bridge, workspace_root, prompt, false);
}

fn start_live_chat_with_retry(
    app: &mut TuiApp,
    bridge: &DaemonBridge,
    workspace_root: Option<&Path>,
    prompt: &str,
    retried_restart: bool,
) {
    let repo_id = canonical_tui_repo_id(workspace_root);
    let mut taken_up = None;
    let session_id = match app.active_chat_session_id.clone() {
        Some(selected) => selected,
        None => match bridge.list_chat_sessions() {
            Ok(rows) => {
                let id = newest_repo_chat(&rows, repo_id.as_deref()).unwrap_or_default();
                taken_up = rows.into_iter().find(|row| row.session_id == id);
                id
            }
            Err(_) => String::new(),
        },
    };
    if !session_id.is_empty() {
        // The app takes up a stored chat, for example after a restart. Use its stored mode
        // one time. Later the mode of the app counts, because the user can change it.
        if let Some(row) = taken_up {
            let Some(stored) = canonical_session_agent_mode(row.agent_mode.trim()) else {
                app.composer.buffer = prompt.to_owned();
                app.push_chat_line(
                    "[mode] Cannot read the mode of this chat. Set it with /agent, then send again (message kept in the composer).",
                );
                return;
            };
            app.active_mode = mode_of_resumed_chat(&app.active_mode, stored);
        }
        app.active_chat_session_id = Some(session_id.clone());
    }
    // Record stream.txt and events.jsonl identity now, so the poll shows only this
    // turn's writes and never re-shows a past turn's output.
    let (baseline, events_baseline) = if session_id.is_empty() {
        (None, None)
    } else {
        let cuj1_dir = bridge.state_dir().join("cuj1").join(&session_id);
        let meta_of = |name: &str| {
            std::fs::metadata(cuj1_dir.join(name))
                .ok()
                .and_then(|m| m.modified().ok().map(|t| (t, m.len())))
        };
        (meta_of("stream.txt"), meta_of("events.jsonl"))
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let state_dir = bridge.state_dir().to_path_buf();
    let saved_prompt = prompt.to_owned();
    let prompt = prompt.to_owned();
    let target = app.active_chat_session_id.clone();
    let active_mode = app.effective_agent_mode();
    let active_model = Some(app.active_model.clone());
    let live_repo_id = repo_id.clone();
    std::thread::spawn(move || {
        let worker = DaemonBridge::new(state_dir);
        let _ = tx.send(worker.send_chat_prompt_with_options(
            target.as_deref(),
            &prompt,
            srx_proto::InboxDeliveryMode::Steer,
            false,
            &active_mode,
            active_model.as_deref(),
            repo_id.as_deref(),
        ));
    });
    app.live_chat = Some(crate::app::LiveChatWait {
        session_id,
        repo_id: live_repo_id,
        baseline,
        turn_started: false,
        shown: 0,
        streamed_text: String::new(),
        events_baseline,
        events_started: false,
        events_shown: 0,
        assistant_line_open: false,
        prompt: saved_prompt,
        workspace_root: workspace_root.map(Path::to_path_buf),
        retried_restart,
        rx,
    });
}

fn is_daemon_disconnected_error(err: &str) -> bool {
    err.contains("Connection refused")
        || err.contains("No such file or directory")
        || err.contains("Broken pipe")
        || err.contains("Connection reset")
        || err.contains("cannot connect to srxd")
}

fn try_restart_srxd_once(state_dir: &Path, workspace_root: Option<&Path>) -> Result<(), String> {
    let bin = srx_sys::resolve_helper_bin("srxd")
        .ok_or_else(|| "srxd helper binary not found".to_owned())?;
    let ws = workspace_root
        .map(Path::to_path_buf)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("--state-dir")
        .arg(state_dir)
        .arg("--workspace")
        .arg(&ws)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for key in srx_sandbox_sys::PROVIDER_API_KEY_ENV {
        cmd.env_remove(key);
    }
    let _child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
    let probe = DaemonBridge::new(state_dir.to_path_buf());
    for _ in 0..60 {
        if probe.list_chat_sessions().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("srxd did not become ready within 3s".to_owned())
}

fn sanitize_tui_tool_field(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_space = false;
    for c in raw.chars() {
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

fn format_live_tool_event_line(raw_json_line: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw_json_line.trim()).ok()?;
    let kind = val.get("kind")?.as_str()?;
    let name = sanitize_tui_tool_field(val.get("name")?.as_str().unwrap_or("tool"), 64);
    match kind {
        "tool_start" => {
            let args_preview = val
                .get("args_preview")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_tui_tool_field(s, 180))
                .unwrap_or_default();
            if args_preview.is_empty() {
                Some(format!("[tool] {name}"))
            } else {
                Some(format!("[tool] {name} {args_preview}"))
            }
        }
        "tool_done" => {
            let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let tag = if ok { "tool ok" } else { "tool err" };
            let summary = val
                .get("summary")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_tui_tool_field(s, 180))
                .unwrap_or_default();
            if summary.is_empty() {
                Some(format!("[{tag}] {name}"))
            } else {
                Some(format!("[{tag}] {name}: {summary}"))
            }
        }
        "tool_denied" => {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_tui_tool_field(s, 180))
                .unwrap_or_default();
            if reason.is_empty() {
                Some(format!("[tool denied] {name}"))
            } else {
                Some(format!("[tool denied] {name}: {reason}"))
            }
        }
        _ => None,
    }
}

fn read_new_live_tool_lines(state_dir: &Path, live: &mut crate::app::LiveChatWait) -> Vec<String> {
    if live.session_id.is_empty() {
        return Vec::new();
    }
    let path = state_dir
        .join("cuj1")
        .join(&live.session_id)
        .join("events.jsonl");
    if !live.events_started {
        let current = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
        live.events_started = turn_write_seen(live.events_baseline, current);
    }
    if !live.events_started {
        return Vec::new();
    }
    let Some(text) = srx_sys::read_regular_file_capped(&path, 4 * 1024 * 1024, "cuj1-events")
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return Vec::new();
    };
    if text.len() <= live.events_shown || !text.is_char_boundary(live.events_shown) {
        return Vec::new();
    }
    let Some(rel_end) = text[live.events_shown..].rfind('\n') else {
        return Vec::new();
    };
    let end = live.events_shown + rel_end + 1;
    let slice = &text[live.events_shown..end];
    live.events_shown = end;
    slice
        .lines()
        .filter_map(format_live_tool_event_line)
        .collect()
}

/// True when stream.txt shows this turn's write: the file appeared, vanished,
/// changed length, or has a later modified time than the baseline. The daemon
/// rewrites the file at a turn's start. When two writes share a modified time
/// and a length, this stays false and the final reply shows the complete text.
fn turn_write_seen(
    baseline: Option<(std::time::SystemTime, u64)>,
    current: Option<(std::time::SystemTime, u64)>,
) -> bool {
    match (baseline, current) {
        (None, Some(_)) | (Some(_), None) => true,
        (None, None) => false,
        (Some((bt, bl)), Some((ct, cl))) => ct != bt || cl != bl,
    }
}

/// The final text repeats the streamed answer and may add a trailing note the
/// stream never carries. A plain prefix test fails when the stream holds other
/// text before the answer. This returns the final text after the longest stream
/// suffix that is a prefix of it, so the answer never repeats and no note is lost.
fn unshown_suffix<'a>(streamed: &str, full: &'a str) -> &'a str {
    let max = streamed.len().min(full.len());
    let mut overlap = 0usize;
    let mut len = max;
    while len > 0 {
        if full.is_char_boundary(len) {
            let start = streamed.len() - len;
            if streamed.is_char_boundary(start)
                && streamed.as_bytes()[start..] == full.as_bytes()[..len]
            {
                overlap = len;
                break;
            }
        }
        len -= 1;
    }
    &full[overlap..]
}

fn poll_live_chat(app: &mut TuiApp, bridge: Option<&DaemonBridge>) -> bool {
    if app.live_chat.is_none() {
        return false;
    }
    let mut dirty = false;
    if let Some(b) = bridge {
        let mut pending_delta: Option<String> = None;
        let mut pending_tool_lines: Vec<String> = Vec::new();
        let mut resolved_sid: Option<String> = None;
        if let Some(live) = app.live_chat.as_mut() {
            let session_id = if live.session_id.is_empty() {
                // The list holds the chats of all repositories. Wait for the one of this turn.
                b.list_chat_sessions()
                    .ok()
                    .and_then(|rows| newest_repo_chat(&rows, live.repo_id.as_deref()))
                    .unwrap_or_default()
            } else {
                live.session_id.clone()
            };
            if !session_id.is_empty() {
                live.session_id = session_id.clone();
                resolved_sid = Some(session_id.clone());
                let path = b
                    .state_dir()
                    .join("cuj1")
                    .join(&session_id)
                    .join("stream.txt");
                if !live.turn_started {
                    let current = std::fs::metadata(&path)
                        .ok()
                        .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
                    live.turn_started = turn_write_seen(live.baseline, current);
                }
                if live.turn_started
                    && let Some(text) =
                        srx_sys::read_regular_file_capped(&path, 4 * 1024 * 1024, "cuj1-stream")
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                    && text.len() > live.shown
                    && text.is_char_boundary(live.shown)
                {
                    let delta = text[live.shown..].to_owned();
                    live.shown = text.len();
                    live.streamed_text = text;
                    if !delta.is_empty() {
                        pending_delta = Some(delta);
                    }
                }
                pending_tool_lines = read_new_live_tool_lines(b.state_dir(), live);
            }
        }
        if let Some(sid) = resolved_sid {
            app.active_chat_session_id = Some(sid);
        }
        if let Some(delta) = pending_delta {
            let open = app
                .live_chat
                .as_ref()
                .is_some_and(|live| live.assistant_line_open);
            // A notice can follow the answer, so the answer is not always the last entry.
            let answer = app
                .chat_lines
                .len()
                .checked_sub(app.lines_after_answer.saturating_add(1))
                .filter(|_| open);
            if let Some(line) = answer.and_then(|i| app.chat_lines.get_mut(i)) {
                line.push_str(&delta);
            } else {
                app.push_chat_text(&delta);
                app.lines_after_answer = 0;
                if let Some(live) = app.live_chat.as_mut() {
                    live.assistant_line_open = true;
                }
            }
            dirty = true;
        }
        if !pending_tool_lines.is_empty() {
            for line in pending_tool_lines {
                app.push_chat_line(&line);
            }
            if let Some(live) = app.live_chat.as_mut() {
                live.assistant_line_open = false;
            }
            dirty = true;
        }
        let should_poll_approvals = app
            .last_live_approval_poll
            .is_none_or(|prev| prev.elapsed() >= Duration::from_millis(200));
        if should_poll_approvals {
            app.last_live_approval_poll = Some(Instant::now());
            if let Ok(approvals) = b.list_approvals()
                && crate::daemon::sync_pending_approval_modal(app, &approvals)
            {
                dirty = true;
            }
        }
    }
    match app.live_chat.as_ref().map(|live| live.rx.try_recv()) {
        Some(Ok(Ok(resp))) => {
            if let Some(b) = bridge {
                let final_tool_lines = app
                    .live_chat
                    .as_mut()
                    .map(|live| read_new_live_tool_lines(b.state_dir(), live))
                    .unwrap_or_default();
                for line in final_tool_lines {
                    app.push_chat_line(&line);
                }
            }
            let (started, streamed_text) = app
                .live_chat
                .as_ref()
                .map(|live| (live.turn_started, live.streamed_text.clone()))
                .unwrap_or((false, String::new()));
            app.live_chat = None;
            if !started {
                // The poll saw no write for this turn, so nothing was shown. Show
                // the complete final text, even when it equals the last answer.
                app.push_chat_text(&resp.assistant_text);
            } else if resp.assistant_text != "Steered immediately" {
                // The final text repeats the streamed answer and may add a trailing
                // note. Show only the part the stream did not already show.
                let tail = unshown_suffix(&streamed_text, &resp.assistant_text);
                if !tail.trim().is_empty() {
                    app.push_chat_line(tail.trim_start());
                }
            }
            refresh_tui_diff_review(app, bridge, false);
            true
        }
        Some(Ok(Err(err))) => {
            let live = app.live_chat.take();
            let disconnected = is_daemon_disconnected_error(&err);
            if let Some(live) = live {
                if disconnected
                    && !live.retried_restart
                    && let Some(b) = bridge
                {
                    match try_restart_srxd_once(b.state_dir(), live.workspace_root.as_deref()) {
                        Ok(()) => {
                            app.push_chat_line("[daemon] Restarted srxd; retrying prompt...");
                            start_live_chat_with_retry(
                                app,
                                b,
                                live.workspace_root.as_deref(),
                                &live.prompt,
                                true,
                            );
                            return true;
                        }
                        Err(restart_err) => {
                            if app.composer.buffer.is_empty() {
                                app.composer.buffer = live.prompt;
                            }
                            app.push_chat_line(&format!(
                                "[chat error] srxd stopped and restart failed ({restart_err}). Prompt restored to composer."
                            ));
                            return true;
                        }
                    }
                }
                if disconnected && app.composer.buffer.is_empty() {
                    app.composer.buffer = live.prompt;
                }
            }
            app.push_chat_line(&format!("[chat error] {err}"));
            true
        }
        Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
            app.live_chat = None;
            app.push_chat_line("[chat error] chat worker disconnected");
            true
        }
        _ => dirty,
    }
}

/// Maximum UTF-8 bytes accepted in the interactive composer buffer. Mirrors the
/// daemon inline prompt ceiling (`CHAT_INLINE_PROMPT_MAX_BYTES`, `48 KiB`), which the
/// proto sizes to keep `CMD_CHAT_PROMPT` under `SocketPlane::Client`'s `64 KiB` frame cap.
pub const MAX_COMPOSER_BUF_BYTES: usize = srx_proto::CHAT_INLINE_PROMPT_MAX_BYTES;
/// Headroom under `INLINE_PAYLOAD_CAP` reserved for the `ChatPromptReq` JSON envelope
/// (session id, mode, model, field names) when checking an outgoing prompt.
const COMPOSER_SEND_RESERVE_BYTES: usize = 2 * 1024;
const MAX_REPORT_TITLE_BYTES: usize = 256;
const MAX_REPORT_BODY_BYTES: usize = 8_192;
const MAX_SEARCH_DISPLAY_HITS: usize = 15;

fn refresh_tui_diff_review(app: &mut TuiApp, bridge: Option<&DaemonBridge>, announce: bool) {
    if let Some(b) = bridge {
        let active_sid = app.active_chat_session_id.clone();
        match b.sync_session_diff(app, active_sid.as_deref()) {
            Ok(n) if announce => {
                if n > 0 {
                    app.push_chat_line(&format!("[diff] Loaded {n} file section(s)."));
                } else {
                    app.push_chat_line("[diff] No changes found for active session.");
                }
            }
            Err(e) if announce => app.push_chat_line(&format!("[diff] {e}")),
            _ => {}
        }
    } else if announce && app.diff_review.hunks.is_empty() {
        app.push_chat_line("[diff] Standalone mode (no --state-dir configured).");
    }
}

/// Options passed from the unified `srx` binary into the interactive TUI loop.
/// Standalone multicall focus mode routed into `srx-tui` (`design/apps.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TuiAppMode {
    Terminal,
    Editor,
    Chat,
    Browser,
}

impl TuiAppMode {
    /// Returns the canonical lowercase CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Editor => "editor",
            Self::Chat => "chat",
            Self::Browser => "browser",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TuiRunOptions {
    pub mini: bool,
    pub theme: Option<String>,
    pub cvd_safe: Option<bool>,
    pub ascii_icons: bool,
    pub nerd_font: bool,
    pub font_profile: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub esc_timeout_ms: u64,
    pub enable_kkp: bool,
    pub app_mode: Option<TuiAppMode>,
    pub posture_badge: &'static str,
    pub continue_last: bool,
    pub initial_session_id: Option<String>,
    pub initial_model: Option<String>,
    pub initial_mode: Option<String>,
}

impl Default for TuiRunOptions {
    fn default() -> Self {
        Self {
            mini: false,
            theme: None,
            cvd_safe: None,
            ascii_icons: false,
            nerd_font: false,
            font_profile: None,
            state_dir: None,
            esc_timeout_ms: crate::editor::DEFAULT_ESC_TIMEOUT_MS,
            enable_kkp: true,
            app_mode: None,
            posture_badge: "ADE: Cedar + Sandbox",
            continue_last: false,
            initial_session_id: None,
            initial_model: None,
            initial_mode: None,
        }
    }
}

pub(crate) fn build_init_agents_md_prompt(extra_guidance: &str) -> String {
    let mut prompt = "Inspect this repository root, build manifests, directory layout, test and lint commands, and existing docs (AGENTS.md, CLAUDE.md, README.md). Create or update a concise AGENTS.md at the repository root with build, test, lint, and architecture rules for agents.".to_owned();
    let trimmed = extra_guidance.trim();
    if !trimmed.is_empty() {
        prompt.push_str("\nAdditional focus: ");
        prompt.push_str(trimmed);
    }
    prompt
}

fn resolve_tui_startup_session<'a>(
    rows: &'a [srx_proto::ChatSessionRecord],
    opts: &TuiRunOptions,
    repo_id: Option<&str>,
) -> Option<&'a srx_proto::ChatSessionRecord> {
    if let Some(raw) = opts
        .initial_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle = raw.to_ascii_lowercase();
        if let Some(exact) = rows
            .iter()
            .find(|r| r.session_id.eq_ignore_ascii_case(&needle))
        {
            return Some(exact);
        }
        return rows
            .iter()
            .find(|r| r.session_id.to_ascii_lowercase().starts_with(&needle));
    }
    if opts.continue_last {
        let sid = newest_repo_chat(rows, repo_id)?;
        return rows.iter().find(|r| r.session_id == sid);
    }
    None
}

fn apply_tui_startup_options(
    app: &mut TuiApp,
    opts: &TuiRunOptions,
    bridge: Option<&DaemonBridge>,
    workspace_root: Option<&Path>,
) {
    if let Some(mode) = opts
        .initial_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        app.active_mode = DaemonBridge::normalize_tui_agent_mode(mode).to_owned();
    }
    if let Some(model) = opts
        .initial_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        app.active_model = app.scrub_text(model);
    }
    if opts.initial_session_id.is_none() && !opts.continue_last {
        return;
    }
    let Some(b) = bridge else {
        return;
    };
    let tag = if opts.initial_session_id.is_some() {
        "resume"
    } else {
        "continue"
    };
    let repo_id = canonical_tui_repo_id(workspace_root);
    match b.list_chat_sessions() {
        Ok(rows) => {
            if let Some(matched) = resolve_tui_startup_session(&rows, opts, repo_id.as_deref()) {
                select_chat_session(app, &matched.session_id);
                if opts.initial_mode.is_none() && !matched.agent_mode.trim().is_empty() {
                    app.active_mode = matched.agent_mode.clone();
                }
                let turn_tag = match b.get_chat_session(&matched.session_id) {
                    Ok(detail) => {
                        let count = detail.nodes.len();
                        replay_session_nodes_into_chat(app, &detail.nodes);
                        format!(" [{count} turn(s)]")
                    }
                    Err(_) => String::new(),
                };
                refresh_tui_diff_review(app, Some(b), false);
                let sid = app.scrub_text(&matched.session_id);
                let mode = app.scrub_text(&app.active_mode);
                if opts.initial_session_id.is_some() {
                    app.push_chat_line(&format!(
                        "[resume] active session set to {sid} ({mode}){turn_tag}"
                    ));
                } else {
                    app.push_chat_line(&format!(
                        "[continue] resumed workspace session {sid} ({mode}){turn_tag}"
                    ));
                }
            } else if let Some(req_sid) = opts.initial_session_id.as_deref() {
                app.push_chat_line(&format!(
                    "[resume] Session '{}' not found.",
                    app.scrub_text(req_sid)
                ));
            } else {
                app.push_chat_line("[continue] No durable session found for this workspace.");
            }
        }
        Err(e) => app.push_chat_line(&format!("[{tag}] {e}")),
    }
}

/// Returns the static Escape-sequence disambiguation duration (`0 ms` bypasses delay).
pub const fn resolve_esc_timeout(esc_timeout_ms: u64) -> Duration {
    Duration::from_millis(esc_timeout_ms)
}

/// Pushes or pops the Kitty Keyboard Protocol disambiguation flag on `writer` (best-effort).
pub fn apply_kkp_attach<W: io::Write>(writer: &mut W, enable: bool) -> bool {
    if enable {
        execute!(
            writer,
            crossterm::event::PushKeyboardEnhancementFlags(
                crossterm::event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES
            )
        )
        .is_ok()
    } else {
        execute!(writer, crossterm::event::PopKeyboardEnhancementFlags).is_ok()
    }
}

/// Enables or disables terminal bracketed paste on `writer` (best-effort).
///
/// With bracketed paste on, crossterm delivers a paste as one `Event::Paste`.
/// The composer then inserts it without a submit. The terminal guard disables
/// it again, so a quit, an error, or a panic restores the terminal.
pub fn apply_bracketed_paste<W: io::Write>(writer: &mut W, enable: bool) -> bool {
    if enable {
        execute!(writer, crossterm::event::EnableBracketedPaste).is_ok()
    } else {
        execute!(writer, crossterm::event::DisableBracketedPaste).is_ok()
    }
}

/// Control action returned by [`handle_key_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiLoopAction {
    Continue,
    Quit,
}

/// Writes the terminal-restore escape sequence to `writer`: pop the keyboard
/// protocol, stop bracketed paste, leave the alternate screen, show the cursor.
/// The raw guard and the fatal-signal handler share it, so a quit, an error, or
/// a closed window restores the same terminal state.
fn write_terminal_restore_escapes<W: io::Write>(writer: &mut W) {
    let _ = apply_kkp_attach(writer, false);
    let _ = apply_bracketed_paste(writer, false);
    let _ = execute!(writer, LeaveAlternateScreen, crossterm::cursor::Show);
}

struct RawTerminalGuard;

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        write_terminal_restore_escapes(&mut stdout);
    }
}

/// Restores the default fatal-signal disposition when the interactive loop
/// returns, so a later `SIGHUP` or `SIGTERM` ends the process as usual.
struct FatalRestoreGuard;

impl Drop for FatalRestoreGuard {
    fn drop(&mut self) {
        srx_sandbox_sys::disarm_terminal_restore();
    }
}

fn next_symptom(current: Option<ReportSymptomKind>) -> ReportSymptomKind {
    match current {
        Some(ReportSymptomKind::Crash) => ReportSymptomKind::WrongResult,
        Some(ReportSymptomKind::WrongResult) => ReportSymptomKind::Regression,
        Some(ReportSymptomKind::Regression) => ReportSymptomKind::DocOrSpecDefect,
        Some(ReportSymptomKind::DocOrSpecDefect) => ReportSymptomKind::SecurityPolicy,
        Some(ReportSymptomKind::SecurityPolicy) | None => ReportSymptomKind::Crash,
    }
}

fn format_request_id(bytes: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

const MAX_TUI_RESUME_REPLAY_NODES: usize = 40;

fn approval_decision_note(decision: ApprovalDecisionOption) -> Option<String> {
    match decision {
        ApprovalDecisionOption::AllowScopedSession => Some("allow_for_session".to_owned()),
        ApprovalDecisionOption::AllowOnce
        | ApprovalDecisionOption::Deny
        | ApprovalDecisionOption::AskQuestion => None,
    }
}

fn replay_session_nodes_into_chat(app: &mut TuiApp, nodes: &[srx_proto::ChatNodeRecord]) {
    app.chat_lines.clear();
    let start = nodes.len().saturating_sub(MAX_TUI_RESUME_REPLAY_NODES);
    for node in &nodes[start..] {
        let content = app.scrub_text(&node.content);
        if content.trim().is_empty() {
            continue;
        }
        let prefix = match node.role.trim().to_ascii_lowercase().as_str() {
            "user" => "you> ".to_owned(),
            "assistant" => "assistant> ".to_owned(),
            _ => format!("[{}] ", app.scrub_text(&node.role)),
        };
        app.push_chat_text(&format!("{prefix}{content}"));
    }
}

fn handle_approval_modal_key(app: &mut TuiApp, key: KeyEvent, bridge: Option<&DaemonBridge>) {
    let Some(modal) = app.approval_modal.as_mut() else {
        return;
    };
    let len = ApprovalDecisionOption::ALL.len();
    match key.code {
        KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
            modal.esc_hint_visible = false;
            modal.dwell_hint_visible = false;
            modal.select_next();
        }
        KeyCode::Up | KeyCode::Char('k') => {
            modal.esc_hint_visible = false;
            modal.dwell_hint_visible = false;
            modal.selected_index = (modal.selected_index + len - 1) % len;
        }
        KeyCode::Enter => {
            let Ok(decision) = modal.confirm_with_dwell(modal.elapsed_ms()) else {
                return;
            };
            let scope = modal.card.scope_summary.clone();
            let approval_id = modal
                .daemon_approval_id
                .clone()
                .unwrap_or_else(|| format_request_id(modal.card.request_id));
            let payload_blake3 = modal.payload_blake3;
            let allow = matches!(
                decision,
                ApprovalDecisionOption::AllowOnce | ApprovalDecisionOption::AllowScopedSession
            );
            app.approval_modal = None;
            if let Some(b) = bridge {
                let req = srx_proto::ApprovalDecideReq {
                    approval_id,
                    allow,
                    actor: "srx-tui".to_owned(),
                    note: approval_decision_note(decision),
                    payload_blake3,
                };
                match b.decide_approval(&req) {
                    Ok(_) => app.push_chat_line(&format!(
                        "[approval] {scope} -> {} (dispatched)",
                        decision.label()
                    )),
                    Err(err) => app.push_chat_line(&format!(
                        "[approval] {scope} -> {} (error: {err})",
                        decision.label()
                    )),
                }
            } else {
                app.push_chat_line(&format!("[approval] {scope} -> {}", decision.label()));
            }
        }
        KeyCode::Esc => {
            // `VER-SURF-27`: `Esc` never dismisses or denies a pending approval card.
            modal.handle_escape_blocked();
        }
        _ => {}
    }
}

fn handle_report_modal_key(app: &mut TuiApp, key: KeyEvent) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => {
            app.close_report_composer();
            app.push_chat_line("[report] Closed.");
        }
        KeyCode::Tab => {
            if let Some(modal) = app.report_modal.as_mut() {
                modal.active_field = modal.active_field.next();
            }
        }
        KeyCode::Char('p') if ctrl => {
            let msg = if let Some(modal) = app.report_modal.as_mut() {
                match modal.prepare_preview(&LinearSecretMatcher::new()) {
                    Ok(sha) => format!(
                        "[report] Preview ready (sha256={}..., redactions={}+{}).",
                        &sha[..sha.len().min(12)],
                        modal.path_redaction_count,
                        modal.secret_redaction_count
                    ),
                    Err(e) => format!("[report] {e}"),
                }
            } else {
                return;
            };
            app.push_chat_line(&msg);
        }
        KeyCode::Backspace => {
            if let Some(modal) = app.report_modal.as_mut() {
                match modal.active_field {
                    ReportField::Title => {
                        let mut next = modal.title.clone();
                        next.pop();
                        modal.set_title(next);
                    }
                    ReportField::Body => {
                        let mut next = modal.body.clone();
                        next.pop();
                        modal.set_body(next);
                    }
                    ReportField::Kind | ReportField::Symptom => {}
                }
            }
        }
        KeyCode::Char(' ') | KeyCode::Enter => {
            let Some(modal) = app.report_modal.as_mut() else {
                return;
            };
            match modal.active_field {
                ReportField::Kind => {
                    if modal.kind == ReportKind::Bug {
                        modal.kind = ReportKind::Feature;
                        modal.set_symptom(None);
                    } else {
                        modal.kind = ReportKind::Bug;
                        modal.set_symptom(Some(ReportSymptomKind::WrongResult));
                    }
                }
                ReportField::Symptom => {
                    if modal.kind == ReportKind::Bug {
                        let next = next_symptom(modal.symptom_kind);
                        modal.set_symptom(Some(next));
                    }
                }
                ReportField::Title if key.code == KeyCode::Char(' ') => {
                    if modal.title.len() < MAX_REPORT_TITLE_BYTES {
                        let mut next = modal.title.clone();
                        next.push(' ');
                        modal.set_title(next);
                    }
                }
                ReportField::Body => {
                    let ch = if key.code == KeyCode::Enter {
                        '\n'
                    } else {
                        ' '
                    };
                    if modal.body.len() < MAX_REPORT_BODY_BYTES {
                        let mut next = modal.body.clone();
                        next.push(ch);
                        modal.set_body(next);
                    }
                }
                ReportField::Title => {}
            }
        }
        KeyCode::Char(c) if !ctrl && !c.is_control() && !crate::app::is_bidi_control(c) => {
            if let Some(modal) = app.report_modal.as_mut() {
                match modal.active_field {
                    ReportField::Title => {
                        if modal.title.len().saturating_add(c.len_utf8()) <= MAX_REPORT_TITLE_BYTES
                        {
                            let mut next = modal.title.clone();
                            next.push(c);
                            modal.set_title(next);
                        }
                    }
                    ReportField::Body => {
                        if modal.body.len().saturating_add(c.len_utf8()) <= MAX_REPORT_BODY_BYTES {
                            let mut next = modal.body.clone();
                            next.push(c);
                            modal.set_body(next);
                        }
                    }
                    ReportField::Kind | ReportField::Symptom => {}
                }
            }
        }
        _ => {}
    }
}

/// Processes one keyboard event with strict modal priority and fail-closed defaults.
pub fn handle_key_event(
    app: &mut TuiApp,
    key: KeyEvent,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    if matches!(key.code, KeyCode::Char('a' | 'A'))
        && key.modifiers.contains(KeyModifiers::ALT)
        && let Some(modal) = app.approval_modal.as_mut()
    {
        let minimized = modal.toggle_minimize();
        if minimized {
            app.push_chat_line("[approval] Minimized to header beacon (Alt+A to reopen).");
        } else {
            app.push_chat_line("[approval] Restored approval drawer.");
        }
        return TuiLoopAction::Continue;
    }
    if app.has_open_approval() {
        handle_approval_modal_key(app, key, bridge);
        return TuiLoopAction::Continue;
    }
    if matches!(key.code, KeyCode::Char('s' | 'S'))
        && key.modifiers.contains(KeyModifiers::ALT)
        && !key.modifiers.contains(KeyModifiers::CONTROL)
    {
        app.toggle_status_bar_peek();
        return TuiLoopAction::Continue;
    }
    if app.report_modal.is_some() {
        handle_report_modal_key(app, key);
        return TuiLoopAction::Continue;
    }
    if app.leader_hud.active {
        match key.code {
            KeyCode::Esc => app.cancel_leader(),
            KeyCode::Char(c) => {
                if let SlashCommandResult::DensityChanged(density) =
                    app.handle_leader_key(c, ctx.clone())
                    && let Some(cfg_path) = resolve_user_surface_config_path()
                {
                    let _ = write_user_surface_density(&cfg_path, density);
                }
            }
            _ => app.cancel_leader(),
        }
        return TuiLoopAction::Continue;
    }
    if app.picker.is_some() {
        return handle_picker_modal_key(app, key, ctx, workspace_root, bridge);
    }
    if app.overlay == crate::app::TuiOverlay::AskQuestion {
        match key.code {
            KeyCode::Esc => {
                app.dismiss_question();
                app.push_chat_line("[question] dismissed.");
                return TuiLoopAction::Continue;
            }
            KeyCode::Enter => {
                if let Some(ans) = app.answer_question(0) {
                    app.push_chat_line(&format!("[question] selected: {ans}"));
                }
                return TuiLoopAction::Continue;
            }
            KeyCode::Char(c) if ('1'..='9').contains(&c) => {
                let idx = (c as u8 - b'1') as usize;
                if let Some(ans) = app.answer_question(idx) {
                    app.push_chat_line(&format!("[question] selected: {ans}"));
                }
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.overlay == crate::app::TuiOverlay::AuxPane {
        let count = crate::antigravity::TUI_AUX_TABS.len();
        match key.code {
            KeyCode::Esc => {
                app.overlay = crate::app::TuiOverlay::None;
                return TuiLoopAction::Continue;
            }
            KeyCode::Tab | KeyCode::Right => {
                app.aux_tab_index = (app.aux_tab_index + 1) % count;
                return TuiLoopAction::Continue;
            }
            KeyCode::BackTab | KeyCode::Left => {
                app.aux_tab_index = (app.aux_tab_index + count - 1) % count;
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if let crate::app::TuiOverlay::Roam(tab) = app.overlay {
        match key.code {
            KeyCode::Esc => {
                app.overlay = crate::app::TuiOverlay::None;
            }
            KeyCode::Tab | KeyCode::Right => {
                app.overlay = crate::app::TuiOverlay::Roam(tab.next());
            }
            KeyCode::BackTab | KeyCode::Left => {
                app.overlay = crate::app::TuiOverlay::Roam(tab.prev());
            }
            KeyCode::Char(c @ '1'..='6') => {
                let idx = (c as u8 - b'1') as usize;
                app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::ALL[idx]);
            }
            KeyCode::Up | KeyCode::Char('k') => match tab {
                crate::app::RoamOverlayTab::Places => app.roam.select_place_by_delta(-1),
                crate::app::RoamOverlayTab::Info => app.roam.cycle_info_tab(-1),
                crate::app::RoamOverlayTab::Inbox => app.roam.select_inbox_by_delta(-1),
                crate::app::RoamOverlayTab::Plugins => app.roam.select_plugin_by_delta(-1),
                crate::app::RoamOverlayTab::Docs => app.roam.select_doc_by_delta(-1),
                _ => {}
            },
            KeyCode::Down | KeyCode::Char('j') => match tab {
                crate::app::RoamOverlayTab::Places => app.roam.select_place_by_delta(1),
                crate::app::RoamOverlayTab::Info => app.roam.cycle_info_tab(1),
                crate::app::RoamOverlayTab::Inbox => app.roam.select_inbox_by_delta(1),
                crate::app::RoamOverlayTab::Plugins => app.roam.select_plugin_by_delta(1),
                crate::app::RoamOverlayTab::Docs => app.roam.select_doc_by_delta(1),
                _ => {}
            },
            KeyCode::Char('a') if tab == crate::app::RoamOverlayTab::Places => {
                app.roam.workspace.show_all_things = !app.roam.workspace.show_all_things;
            }
            KeyCode::Char('m') => {
                let (next_str, next_enum) = match app.settings_model.roam_chat_mode_default.as_str()
                {
                    "auto" => ("people", srx_proto::RoamChatMode::People),
                    "people" => ("agent", srx_proto::RoamChatMode::Agent),
                    _ => ("auto", srx_proto::RoamChatMode::Auto),
                };
                app.settings_model.roam_chat_mode_default = next_str.to_owned();
                app.roam.workspace.chat_mode = next_enum;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let _ = b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                        roam_chat_mode_default: Some(next_str.to_owned()),
                        ..srx_proto::AntigravitySettingsUpdateReq::default()
                    });
                }
                app.roam.last_notice = Some(format!("Chat Mode set to {next_str}."));
            }
            KeyCode::Char('y') | KeyCode::Char('n') if tab == crate::app::RoamOverlayTab::Inbox => {
                let decision = if key.code == KeyCode::Char('y') {
                    "submitted"
                } else {
                    "declined"
                };
                if let Some(item) = app
                    .roam
                    .workspace
                    .inbox
                    .get(app.roam.selected_inbox_idx)
                    .cloned()
                {
                    if item.status != "pending" {
                        app.roam.last_notice = Some(format!(
                            "Inbox {} already {}.",
                            item.request_id, item.status
                        ));
                    } else {
                        #[cfg(unix)]
                        if let Some(b) = bridge {
                            match b.roam_inbox_respond(&srx_proto::RoamInboxRespondReq {
                                request_id: item.request_id.clone(),
                                decision: decision.to_owned(),
                                is_tv_kiosk: false,
                                ..srx_proto::RoamInboxRespondReq::default()
                            }) {
                                Ok(updated) => {
                                    app.roam.last_notice = Some(format!(
                                        "Inbox {}: {}.",
                                        updated.request_id, updated.status
                                    ));
                                    if let Some(slot) = app
                                        .roam
                                        .workspace
                                        .inbox
                                        .iter_mut()
                                        .find(|i| i.request_id == updated.request_id)
                                    {
                                        *slot = updated;
                                    }
                                }
                                Err(e) => {
                                    app.roam.last_notice = Some(format!("Inbox error: {e}"));
                                }
                            }
                        } else if let Some(slot) = app
                            .roam
                            .workspace
                            .inbox
                            .get_mut(app.roam.selected_inbox_idx)
                        {
                            slot.status = decision.to_owned();
                            app.roam.last_notice =
                                Some(format!("Inbox {}: {decision}.", slot.request_id));
                        }
                        #[cfg(not(unix))]
                        if let Some(slot) = app
                            .roam
                            .workspace
                            .inbox
                            .get_mut(app.roam.selected_inbox_idx)
                        {
                            slot.status = decision.to_owned();
                            app.roam.last_notice =
                                Some(format!("Inbox {}: {decision}.", slot.request_id));
                        }
                    }
                }
            }
            KeyCode::Char(' ') | KeyCode::Enter if tab == crate::app::RoamOverlayTab::Plugins => {
                if let Some(row) = app.roam.plugins.get(app.roam.selected_plugin_idx).cloned() {
                    let next_enabled = !row.enabled;
                    if !next_enabled && row.required {
                        app.roam.last_notice = Some(format!(
                            "Required plugin '{}' cannot be disabled.",
                            row.name
                        ));
                    } else {
                        #[cfg(unix)]
                        if let Some(b) = bridge {
                            match b.roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                                name: row.name.clone(),
                                enabled: next_enabled,
                                is_tv_kiosk: false,
                            }) {
                                Ok(resp) => {
                                    if let Ok(list) = b.roam_plugin_list() {
                                        app.roam.plugins = list.plugins;
                                    }
                                    app.roam.last_notice = Some(format!(
                                        "Plugin {} enabled={}.",
                                        resp.name, resp.enabled
                                    ));
                                }
                                Err(e) => {
                                    app.roam.last_notice = Some(format!("Plugin error: {e}"));
                                }
                            }
                        } else if let Some(slot) =
                            app.roam.plugins.get_mut(app.roam.selected_plugin_idx)
                        {
                            slot.enabled = next_enabled;
                            slot.verdict = if next_enabled {
                                srx_proto::RoamPluginVerdict::Active
                            } else {
                                srx_proto::RoamPluginVerdict::Off
                            };
                            app.roam.last_notice =
                                Some(format!("Plugin {} enabled={next_enabled}.", slot.name));
                        }
                        #[cfg(not(unix))]
                        if let Some(slot) = app.roam.plugins.get_mut(app.roam.selected_plugin_idx) {
                            slot.enabled = next_enabled;
                            slot.verdict = if next_enabled {
                                srx_proto::RoamPluginVerdict::Active
                            } else {
                                srx_proto::RoamPluginVerdict::Off
                            };
                            app.roam.last_notice =
                                Some(format!("Plugin {} enabled={next_enabled}.", slot.name));
                        }
                    }
                }
            }
            KeyCode::Char('r') if tab == crate::app::RoamOverlayTab::Plugins => {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.roam_plugin_apply() {
                        Ok(resp) => {
                            if let Ok(list) = b.roam_plugin_list() {
                                app.roam.plugins = list.plugins;
                            }
                            app.roam.last_notice = Some(format!(
                                "Applied plugins: {} active, {} off.",
                                resp.active_count, resp.off_count
                            ));
                        }
                        Err(e) => app.roam.last_notice = Some(format!("Apply error: {e}")),
                    }
                } else {
                    app.roam.last_notice =
                        Some("Plugin apply requires live daemon (--state-dir).".to_owned());
                }
                #[cfg(not(unix))]
                {
                    app.roam.last_notice =
                        Some("Plugin apply requires live daemon (--state-dir).".to_owned());
                }
            }
            KeyCode::Enter if tab == crate::app::RoamOverlayTab::Docs => {
                if let Some(entry) = app
                    .roam
                    .docs
                    .as_ref()
                    .and_then(|d| d.docs.get(app.roam.selected_doc_idx))
                    .cloned()
                {
                    app.roam.active_doc_id = Some(entry.id.clone());
                    #[cfg(unix)]
                    if let Some(b) = bridge
                        && let Ok(resp) = b.roam_docs_read(&srx_proto::RoamDocsReq {
                            doc: Some(entry.id.clone()),
                            outline: app.roam.active_doc_outline,
                            section: None,
                        })
                    {
                        app.roam.docs = Some(resp);
                    }
                    app.roam.last_notice = Some(format!("Opened doc '{}'.", entry.id));
                }
            }
            KeyCode::Char('o') if tab == crate::app::RoamOverlayTab::Docs => {
                app.roam.active_doc_outline = !app.roam.active_doc_outline;
                #[cfg(unix)]
                if let Some(b) = bridge
                    && let Some(ref doc_id) = app.roam.active_doc_id
                    && let Ok(resp) = b.roam_docs_read(&srx_proto::RoamDocsReq {
                        doc: Some(doc_id.clone()),
                        outline: app.roam.active_doc_outline,
                        section: None,
                    })
                {
                    app.roam.docs = Some(resp);
                }
                app.roam.last_notice = Some(if app.roam.active_doc_outline {
                    "Doc view: Outline.".to_owned()
                } else {
                    "Doc view: Full.".to_owned()
                });
            }
            KeyCode::Backspace if tab == crate::app::RoamOverlayTab::Docs => {
                app.roam.active_doc_id = None;
                app.roam.active_doc_outline = false;
                #[cfg(unix)]
                if let Some(b) = bridge
                    && let Ok(resp) = b.roam_docs_read(&srx_proto::RoamDocsReq::default())
                {
                    app.roam.docs = Some(resp);
                }
                app.roam.last_notice = Some("Docs index.".to_owned());
            }
            KeyCode::Char('r') => {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    hydrate_tui_roam_from_bridge(app, b);
                    app.roam.last_notice = Some("Synced Roam state.".to_owned());
                } else {
                    app.roam.last_notice =
                        Some("Sync requires live daemon (--state-dir).".to_owned());
                }
                #[cfg(not(unix))]
                {
                    app.roam.last_notice =
                        Some("Sync requires live daemon (--state-dir).".to_owned());
                }
            }
            _ => {}
        }
        return TuiLoopAction::Continue;
    }
    if app.context_overlay.visible && key.code == KeyCode::Esc {
        app.context_overlay.visible = false;
        return TuiLoopAction::Continue;
    }
    if app.overlay != crate::app::TuiOverlay::None && key.code == KeyCode::Esc {
        app.overlay = crate::app::TuiOverlay::None;
        return TuiLoopAction::Continue;
    }
    if app.overlay == crate::app::TuiOverlay::Settings
        && matches!(key.code, KeyCode::Left | KeyCode::Right)
    {
        let delta = if key.code == KeyCode::Left { -1 } else { 1 };
        let profile = app.step_morph_slider(delta);
        if let Some(cfg_path) = resolve_user_surface_config_path() {
            let _ = write_user_surface_profile(&cfg_path, profile);
        }
        return TuiLoopAction::Continue;
    }
    if app.review_route.active
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
        && app.overlay == crate::app::TuiOverlay::None
        && app.approval_modal.as_ref().is_none_or(|m| !m.is_open())
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
    {
        let action = crate::review::dispatch_review_key(&mut app.review_route, key);
        if action != crate::review::ReviewKeyAction::Ignored {
            if let Some(status) = app.review_route.last_status.take() {
                app.push_chat_line(&format!("[review] {status}"));
            }
            return TuiLoopAction::Continue;
        }
    }
    if app.outliner.active
        && app.outliner.editing_mode
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
        && app.overlay == crate::app::TuiOverlay::None
        && app.approval_modal.as_ref().is_none_or(|m| !m.is_open())
        && key.modifiers == KeyModifiers::CONTROL
    {
        match key.code {
            KeyCode::Char('b') => {
                let _ = app.outliner.wrap_inline_markup_at_cursor("**", "**");
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('i') => {
                let _ = app.outliner.wrap_inline_markup_at_cursor("*", "*");
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('e') => {
                let _ = app.outliner.wrap_inline_markup_at_cursor("`", "`");
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.outliner.active
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
        && app.overlay == crate::app::TuiOverlay::None
        && app.approval_modal.as_ref().is_none_or(|m| !m.is_open())
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
    {
        if app.outliner.view_mode == crate::outliner::TuiOutlinerViewMode::Srs {
            if matches!(key.code, KeyCode::Char('/')) {
                // Allow slash-command entry in the composer.
            } else {
                let rating = match key.code {
                    KeyCode::Down | KeyCode::Char('j') => {
                        app.outliner.select_next_srs_card();
                        return TuiLoopAction::Continue;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        app.outliner.select_prev_srs_card();
                        return TuiLoopAction::Continue;
                    }
                    KeyCode::Char(' ') | KeyCode::Enter => {
                        app.outliner.toggle_srs_answer();
                        return TuiLoopAction::Continue;
                    }
                    KeyCode::Char('1') => Some(srx_proto::SrsRating::Again),
                    KeyCode::Char('2') => Some(srx_proto::SrsRating::Hard),
                    KeyCode::Char('3') => Some(srx_proto::SrsRating::Good),
                    KeyCode::Char('4') => Some(srx_proto::SrsRating::Easy),
                    KeyCode::Esc => {
                        app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                        return TuiLoopAction::Continue;
                    }
                    _ => return TuiLoopAction::Continue,
                };
                if let Some(rating) = rating {
                    if let Some(card) = app.outliner.srs_cards.get(app.outliner.selected_srs_idx) {
                        let block_id = card.block_id;
                        let slug = card.slug.clone();
                        if let (Some(b), Some(root)) = (bridge, workspace_root) {
                            let now_epoch_s = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                            match b.srs_record_review(&srx_proto::SrsRecordReviewReq {
                                vault_root: root.display().to_string(),
                                block_id,
                                rating,
                                now_epoch_s,
                            }) {
                                Ok(resp) => {
                                    app.outliner.apply_srs_review_resp(resp);
                                }
                                Err(err) => {
                                    app.push_chat_line(&format!("[srs] {err}"));
                                }
                            }
                        } else {
                            if let Some(c) = app
                                .outliner
                                .srs_cards
                                .get_mut(app.outliner.selected_srs_idx)
                            {
                                c.last_rating = Some(rating);
                                c.repetitions = match rating {
                                    srx_proto::SrsRating::Again => 0,
                                    _ => c.repetitions.saturating_add(1),
                                };
                            }
                            app.outliner.srs_answer_revealed = false;
                            app.outliner.status_banner = Some(format!(
                                "Rated '{slug}' ({rating:?}) locally (daemon offline)"
                            ));
                            app.outliner.select_next_srs_card();
                        }
                    }
                    return TuiLoopAction::Continue;
                }
            }
        } else if app.outliner.view_mode == crate::outliner::TuiOutlinerViewMode::Journals {
            match key.code {
                KeyCode::Char('/') => {
                    // Allow slash-command entry in the composer.
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    app.outliner.select_next_journal();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    app.outliner.select_prev_journal();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Enter => {
                    if let (Some(rel), Some(root)) =
                        (app.outliner.selected_journal_rel_path(), workspace_root)
                    {
                        match app.outliner.open_rel_path_or_starter(root, &rel) {
                            Ok(_) => {
                                app.outliner.view_mode =
                                    crate::outliner::TuiOutlinerViewMode::Outliner;
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                            }
                            Err(err) => {
                                app.outliner.status_banner = Some(format!("Open failed: {err}"));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Esc => {
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                    return TuiLoopAction::Continue;
                }
                _ => return TuiLoopAction::Continue,
            }
        } else if app.outliner.view_mode == crate::outliner::TuiOutlinerViewMode::Pages {
            match key.code {
                KeyCode::Char('/') => {
                    // Allow slash-command entry in the composer.
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    app.outliner.select_next_page();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    app.outliner.select_prev_page();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('f') => {
                    app.outliner.pages_only_favorites = !app.outliner.pages_only_favorites;
                    app.outliner.pages_selected_idx = 0;
                    return TuiLoopAction::Continue;
                }
                KeyCode::Enter => {
                    if let (Some(rel), Some(root)) =
                        (app.outliner.selected_page_rel_path(), workspace_root)
                    {
                        match app.outliner.open_rel_path_or_starter(root, &rel) {
                            Ok(_) => {
                                app.outliner.view_mode =
                                    crate::outliner::TuiOutlinerViewMode::Outliner;
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                            }
                            Err(err) => {
                                app.outliner.status_banner = Some(format!("Open failed: {err}"));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Esc => {
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                    return TuiLoopAction::Continue;
                }
                _ => return TuiLoopAction::Continue,
            }
        } else if app.outliner.view_mode == crate::outliner::TuiOutlinerViewMode::Graph {
            match key.code {
                KeyCode::Char('/') => {
                    // Allow slash-command entry in the composer.
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    app.outliner.select_next_graph_node();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    app.outliner.select_prev_graph_node();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Enter => {
                    if let (Some(slug), Some(root)) =
                        (app.outliner.selected_graph_slug(), workspace_root)
                    {
                        match app.outliner.open_slug(root, &slug) {
                            Ok(rel) => {
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                                app.push_chat_line(&format!("[graph] opened {rel}"));
                            }
                            Err(err) => {
                                app.outliner.status_banner = Some(format!("Open failed: {err}"));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Esc => {
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                    return TuiLoopAction::Continue;
                }
                _ => return TuiLoopAction::Continue,
            }
        } else if app.outliner.editing_mode {
            match key.code {
                KeyCode::Esc => {
                    if !app.outliner.dismiss_completion() {
                        app.outliner.exit_edit_mode();
                        if app.outliner.dirty
                            && let (Some(b), Some(root)) = (bridge, workspace_root)
                        {
                            match app.outliner.save_to_daemon(b, root) {
                                Ok(_) => refresh_tui_outliner_context(app, workspace_root, bridge),
                                Err(err) => app.push_chat_line(&format!("[outliner] save: {err}")),
                            }
                        }
                    }
                }
                KeyCode::Up => {
                    let _ = app.outliner.move_completion_selection(-1);
                }
                KeyCode::Down => {
                    let _ = app.outliner.move_completion_selection(1);
                }
                KeyCode::Enter => {
                    if !matches!(app.outliner.accept_completion(), Ok(true)) {
                        let _ = app.outliner.split_or_insert_block();
                    }
                }
                KeyCode::Backspace => {
                    let _ = app.outliner.backspace_in_focused_block();
                }
                KeyCode::Delete => {
                    let _ = app.outliner.delete_in_focused_block();
                }
                KeyCode::Left => app.outliner.move_edit_cursor_left(),
                KeyCode::Right => app.outliner.move_edit_cursor_right(),
                KeyCode::Home => app.outliner.move_edit_cursor_home(),
                KeyCode::End => app.outliner.move_edit_cursor_end(),
                KeyCode::Tab => {
                    let _ = app.outliner.indent_current();
                }
                KeyCode::BackTab => {
                    let _ = app.outliner.outdent_current();
                }
                KeyCode::Char(c) => {
                    let _ = app.outliner.insert_char_in_focused_block(c);
                }
                _ => {}
            }
            return TuiLoopAction::Continue;
        } else {
            match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    app.outliner.move_focus_down();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    app.outliner.move_focus_up();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('i') | KeyCode::Char('e') => {
                    app.outliner.enter_edit_mode();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('o') => {
                    let _ = app.outliner.insert_sibling_and_edit();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('w') => {
                    if let (Some(b), Some(root)) = (bridge, workspace_root) {
                        match app.outliner.save_to_daemon(b, root) {
                            Ok(_) => refresh_tui_outliner_context(app, workspace_root, bridge),
                            Err(err) => app.push_chat_line(&format!("[outliner] save: {err}")),
                        }
                    } else {
                        app.outliner.status_banner = Some("Cannot save: daemon offline".to_owned());
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Tab => {
                    let _ = app.outliner.indent_current();
                    return TuiLoopAction::Continue;
                }
                KeyCode::BackTab => {
                    let _ = app.outliner.outdent_current();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char(' ') => {
                    let _ = app.outliner.toggle_task_current();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('p') => {
                    let _ = app.outliner.cycle_priority_current();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('K') => {
                    let _ = app.outliner.move_subtree_up();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('J') => {
                    let _ = app.outliner.move_subtree_down();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('D') => {
                    if app.outliner.delete_focused_subtree() {
                        app.outliner.status_banner = Some("Deleted subtree".to_owned());
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('u') => {
                    let _ = app.outliner.undo();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('U') => {
                    let _ = app.outliner.redo();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('z') => {
                    let _ = app.outliner.toggle_zoom_current();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('Z') => {
                    app.outliner.unzoom();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('g') => {
                    if let (Some(target), Some(root)) =
                        (app.outliner.first_wikilink_in_focused(), workspace_root)
                    {
                        match app.outliner.open_slug(root, &target) {
                            Ok(rel) => {
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                                app.push_chat_line(&format!("[outliner] followed {rel}"));
                            }
                            Err(err) => {
                                app.outliner.status_banner = Some(format!("Follow failed: {err}"));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('P') => {
                    let _ = app.outliner.pin_focused_to_block_stack();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('n') => {
                    app.outliner.include_unlinked = !app.outliner.include_unlinked;
                    refresh_tui_outliner_context(app, workspace_root, bridge);
                    app.outliner.status_banner = Some(format!(
                        "Unlinked mentions: {}",
                        if app.outliner.include_unlinked {
                            "on"
                        } else {
                            "off"
                        }
                    ));
                    return TuiLoopAction::Continue;
                }
                KeyCode::Enter => {
                    app.outliner.toggle_collapse();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('r') => {
                    app.outliner.raw_mode = !app.outliner.raw_mode;
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('b') => {
                    app.outliner.toggle_block_stack_modal();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('[') => {
                    if let Some(root) = workspace_root {
                        let target = app.outliner.journal_rel_path_shifted(Some(root), -1);
                        let _ = app.outliner.open_rel_path_or_starter(root, &target);
                        refresh_tui_outliner_context(app, workspace_root, bridge);
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char(']') => {
                    if let Some(root) = workspace_root {
                        let target = app.outliner.journal_rel_path_shifted(Some(root), 1);
                        let _ = app.outliner.open_rel_path_or_starter(root, &target);
                        refresh_tui_outliner_context(app, workspace_root, bridge);
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('<') => {
                    if let Some(root) = workspace_root {
                        match app.outliner.go_back(root) {
                            Ok(Some(_)) => {
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                            }
                            Ok(None) => {
                                app.outliner.status_banner = Some("No previous page".to_owned());
                            }
                            Err(err) => {
                                app.outliner.status_banner =
                                    Some(crate::outliner::scrub_tui_text(&err));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('>') => {
                    if let Some(root) = workspace_root {
                        match app.outliner.go_forward(root) {
                            Ok(Some(_)) => {
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                            }
                            Ok(None) => {
                                app.outliner.status_banner = Some("No forward page".to_owned());
                            }
                            Err(err) => {
                                app.outliner.status_banner =
                                    Some(crate::outliner::scrub_tui_text(&err));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('H') => {
                    if let Some(root) = workspace_root {
                        match app.outliner.open_namespace_parent(root) {
                            Ok(Some(_)) => {
                                refresh_tui_outliner_context(app, workspace_root, bridge);
                            }
                            Ok(None) => {
                                app.outliner.status_banner = Some("No parent namespace".to_owned());
                            }
                            Err(err) => {
                                app.outliner.status_banner =
                                    Some(crate::outliner::scrub_tui_text(&err));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('f') => {
                    if let Some(root) = workspace_root {
                        match app.outliner.toggle_favorite_active_page(root) {
                            Ok(added) => {
                                app.outliner.status_banner = Some(if added {
                                    "Added to favorites".to_owned()
                                } else {
                                    "Removed from favorites".to_owned()
                                });
                            }
                            Err(err) => {
                                app.outliner.status_banner =
                                    Some(crate::outliner::scrub_tui_text(&err));
                            }
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('a') => {
                    let _ = app.outliner.insert_child_and_edit();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('c') => {
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                        .unwrap_or(0);
                    match app.outliner.toggle_focused_block_clock(now_secs) {
                        Ok(running) => {
                            app.outliner.status_banner = Some(if running {
                                "Clock started".to_owned()
                            } else {
                                "Clock stopped".to_owned()
                            });
                        }
                        Err(err) => {
                            app.outliner.status_banner =
                                Some(crate::outliner::scrub_tui_text(&err));
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('y') => {
                    match app.outliner.ensure_focused_block_uuid() {
                        Ok(ref_str) => {
                            app.outliner.status_banner = Some(format!(
                                "Block ref {}",
                                crate::outliner::scrub_tui_text(&ref_str)
                            ));
                        }
                        Err(err) => {
                            app.outliner.status_banner =
                                Some(crate::outliner::scrub_tui_text(&err));
                        }
                    }
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('m') => {
                    app.outliner.journals_selected_idx = 0;
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Journals;
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('l') => {
                    app.outliner.pages_selected_idx = 0;
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Pages;
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('C') => {
                    app.outliner.collapse_all();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Char('E') => {
                    app.outliner.expand_all();
                    return TuiLoopAction::Continue;
                }
                KeyCode::Esc => {
                    if app.outliner.block_stack_modal_open {
                        app.outliner.block_stack_modal_open = false;
                    } else if app.outliner.zoomed_block.is_some() {
                        app.outliner.unzoom();
                    } else {
                        app.outliner.active = false;
                    }
                    return TuiLoopAction::Continue;
                }
                _ => {}
            }
        }
    }
    if app.active_pane == crate::app::TuiPane::DagPlan
        && app.composer.buffer.is_empty()
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
        && let Some(review) = app.proposal_review.as_mut()
    {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                review.move_cursor(1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                review.move_cursor(-1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char(' ') => {
                review.toggle_cursor();
                let (sel, total) = (review.selected_count(), review.total_count());
                app.push_chat_line(&format!("[plan] Selected {sel}/{total} steps."));
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('a') => {
                review.select_all();
                let total = review.total_count();
                app.push_chat_line(&format!("[plan] Selected all {total} steps."));
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('c') => {
                review.clear_all();
                let total = review.total_count();
                app.push_chat_line(&format!("[plan] Cleared all steps (0/{total})."));
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }
    if app.active_pane == crate::app::TuiPane::DiffReview
        && app.composer.buffer.is_empty()
        && !key.modifiers.contains(KeyModifiers::CONTROL)
        && !key.modifiers.contains(KeyModifiers::ALT)
    {
        match key.code {
            KeyCode::Char('f') => {
                let expanded = app.diff_review.toggle_boilerplate_hunks();
                app.reset_diff_scroll();
                if expanded {
                    app.push_chat_line("[diff] Expanded boilerplate hunks.");
                } else {
                    app.push_chat_line("[diff] Folded boilerplate hunks.");
                }
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                let total = app.diff_total_rows();
                app.scroll_diff(1, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let total = app.diff_total_rows();
                app.scroll_diff(-1, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::PageDown => {
                let total = app.diff_total_rows();
                app.scroll_diff(12, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::PageUp => {
                let total = app.diff_total_rows();
                app.scroll_diff(-12, total, 1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('g') | KeyCode::Home => {
                app.reset_diff_scroll();
                return TuiLoopAction::Continue;
            }
            KeyCode::Char('G') | KeyCode::End => {
                app.diff_scroll_offset = app.diff_total_rows().saturating_sub(1);
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }

    if app.active_pane == crate::app::TuiPane::ChatPty
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
        && app.overlay == crate::app::TuiOverlay::None
        && !app.outliner.active
    {
        match key.code {
            KeyCode::PageUp => {
                app.scroll_chat_page(-1);
                return TuiLoopAction::Continue;
            }
            KeyCode::PageDown => {
                app.scroll_chat_page(1);
                return TuiLoopAction::Continue;
            }
            KeyCode::Home => {
                app.chat_scroll_to_top();
                return TuiLoopAction::Continue;
            }
            KeyCode::End => {
                app.chat_scroll_to_bottom();
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }

    if app.active_pane == crate::app::TuiPane::Editor
        && app.composer.buffer.is_empty()
        && !app.leader_hud.active
    {
        if !app.editor.imported_sublime_rules.is_empty()
            && let Some(chord) = crossterm_key_to_sublime_chord(key)
            && let Ok(Some(_)) = app.editor.dispatch_imported_sublime_chord(&chord)
        {
            app.zen_mode = app.editor.distraction_free;
            return TuiLoopAction::Continue;
        }
        if app.editor.pending_chord.first_stroke.as_deref() == Some("Ctrl+K") {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            if app.editor.pending_chord.is_expired(now_ms) {
                app.editor.pending_chord.clear();
            } else {
                app.editor.pending_chord.clear();
                match key.code {
                    KeyCode::Esc => {
                        app.editor.status_message = "Cancelled Ctrl+K chord.".to_owned();
                    }
                    KeyCode::Char('d' | 'D') => {
                        let _ = app
                            .editor
                            .session
                            .cursors
                            .skip_next_match(&app.editor.session.buffer);
                    }
                    KeyCode::Char('u' | 'U') => {
                        let _ = app.editor.transform_case(srx_editor::CaseTransform::Upper);
                    }
                    KeyCode::Char('l' | 'L') => {
                        let _ = app.editor.transform_case(srx_editor::CaseTransform::Lower);
                    }
                    KeyCode::Char('k' | 'K') => {
                        let _ = app.editor.delete_to_line_boundary(true);
                    }
                    KeyCode::Backspace => {
                        let _ = app.editor.delete_to_line_boundary(false);
                    }
                    KeyCode::Char('v' | 'V') => {
                        let _ = app.editor.paste_from_history();
                    }
                    _ => {
                        app.editor.status_message = "Unknown Ctrl+K chord.".to_owned();
                    }
                }
                return TuiLoopAction::Continue;
            }
        }
        if app.editor.input_mode != crate::editor::TuiEditorInputMode::Normal {
            match app.editor.input_mode {
                crate::editor::TuiEditorInputMode::Find => match (key.code, key.modifiers) {
                    (KeyCode::Esc, _) => app.editor.close_input_bar(),
                    (KeyCode::Tab, _) => app.editor.open_replace_bar(),
                    (KeyCode::Enter, mods) if mods.contains(KeyModifiers::ALT) => {
                        let _ = app.editor.select_all_find_matches_as_cursors();
                    }
                    (KeyCode::Enter, mods) if mods.contains(KeyModifiers::SHIFT) => {
                        let _ = app.editor.find_prev_match();
                    }
                    (KeyCode::F(3), mods) if mods.contains(KeyModifiers::SHIFT) => {
                        let _ = app.editor.find_prev_match();
                    }
                    (KeyCode::Enter | KeyCode::F(3), _) => {
                        let _ = app.editor.find_next_match();
                    }
                    (KeyCode::Backspace, _) => {
                        let _ = app.editor.pop_find_char();
                    }
                    (KeyCode::Char('c' | 'C'), mods)
                        if mods.contains(KeyModifiers::ALT)
                            && !mods.contains(KeyModifiers::CONTROL) =>
                    {
                        let _ = app.editor.toggle_find_case_sensitive();
                    }
                    (KeyCode::Char('w' | 'W'), mods)
                        if mods.contains(KeyModifiers::ALT)
                            && !mods.contains(KeyModifiers::CONTROL) =>
                    {
                        let _ = app.editor.toggle_find_whole_word();
                    }
                    (KeyCode::Char(c), mods)
                        if !mods.contains(KeyModifiers::CONTROL)
                            && !mods.contains(KeyModifiers::ALT)
                            && !c.is_control()
                            && !crate::app::is_bidi_control(c) =>
                    {
                        let _ = app.editor.push_find_char(c);
                    }
                    _ => {}
                },
                crate::editor::TuiEditorInputMode::Replace => match (key.code, key.modifiers) {
                    (KeyCode::Esc, _) => app.editor.close_input_bar(),
                    (KeyCode::Tab | KeyCode::BackTab, _) => app.editor.open_find_bar(),
                    (KeyCode::Enter, mods) if mods.contains(KeyModifiers::ALT) => {
                        let q = app.editor.find_query.clone();
                        let r = app.editor.replace_text.clone();
                        let cs = app.editor.find_case_sensitive;
                        let ww = app.editor.find_whole_word;
                        match app.editor.replace_all_literal(&q, &r, cs, ww, false) {
                            Ok(n) => {
                                app.editor.close_input_bar();
                                app.editor.status_message = format!("Replaced {n} match(es)");
                            }
                            Err(err) => {
                                app.editor.status_message = format!("Replace failed: {err}");
                            }
                        }
                    }
                    (KeyCode::Enter, _) => {
                        if let Err(err) = app.editor.replace_current_find_match() {
                            app.editor.status_message = format!("Replace failed: {err}");
                        }
                    }
                    (KeyCode::Backspace, _) => app.editor.pop_replace_char(),
                    (KeyCode::Char(c), mods)
                        if !mods.contains(KeyModifiers::CONTROL)
                            && !mods.contains(KeyModifiers::ALT)
                            && !c.is_control()
                            && !crate::app::is_bidi_control(c) =>
                    {
                        app.editor.push_replace_char(c);
                    }
                    _ => {}
                },
                crate::editor::TuiEditorInputMode::Goto => match (key.code, key.modifiers) {
                    (KeyCode::Esc, _) => app.editor.close_input_bar(),
                    (KeyCode::Enter, _) => {
                        if let Err(err) = app.editor.submit_goto_bar() {
                            app.editor.status_message = format!("Goto failed: {err}");
                        }
                    }
                    (KeyCode::Backspace, _) => app.editor.pop_goto_char(),
                    (KeyCode::Char(c), mods)
                        if !mods.contains(KeyModifiers::CONTROL)
                            && !mods.contains(KeyModifiers::ALT)
                            && !c.is_control()
                            && !crate::app::is_bidi_control(c) =>
                    {
                        app.editor.push_goto_char(c);
                    }
                    _ => {}
                },
                crate::editor::TuiEditorInputMode::Normal => {}
            }
            return TuiLoopAction::Continue;
        }
        if matches!(
            app.editor.keymap_mode(),
            srx_editor::KeymapMode::Vim | srx_editor::KeymapMode::Helix
        ) {
            let shell_shortcut = matches!(
                (key.code, key.modifiers),
                (
                    KeyCode::Char('q' | 'Q' | 's' | 'S' | 'f' | 'F' | 'h' | 'H' | 'g' | 'G' | 'p' | 'P'),
                    mods
                ) if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::ALT)
            );
            if !shell_shortcut && let Some(mk) = crossterm_key_to_modal_key(&key) {
                match app.editor.apply_modal_key(&mk) {
                    Ok(out) => {
                        if out.ex_command.as_deref() == Some("w") {
                            if let Some(root) = workspace_root {
                                match app.editor.save_to_disk(root) {
                                    Ok(bytes) => {
                                        app.push_chat_line(&format!(
                                            "[editor] saved {} ({bytes} bytes)",
                                            app.editor.rel_path
                                        ));
                                    }
                                    Err(e) => {
                                        app.editor.status_message = format!("Save failed: {e}");
                                        app.push_chat_line(&format!("[editor] save failed: {e}"));
                                    }
                                }
                            } else {
                                app.editor.status_message =
                                    "No workspace directory configured.".to_owned();
                                app.push_chat_line("[editor] No workspace directory configured.");
                            }
                            return TuiLoopAction::Continue;
                        }
                        if out.handled {
                            return TuiLoopAction::Continue;
                        }
                    }
                    Err(e) => {
                        app.editor.status_message = e.to_string();
                        return TuiLoopAction::Continue;
                    }
                }
            }
        }
        match (key.code, key.modifiers) {
            (KeyCode::Esc, KeyModifiers::NONE) => {
                if app.editor.collapse_selections_to_primary() {
                    return TuiLoopAction::Continue;
                }
            }
            // Isolate Tab (0x09) inside Editor pane: indent selection, expand snippet, or insert tab.
            (KeyCode::Tab, KeyModifiers::NONE) => {
                if app.editor.has_non_empty_selection() {
                    let _ = app.editor.indent_lines(true);
                } else if !matches!(app.editor.try_expand_snippet_at_cursor(), Ok(true)) {
                    let _ = app.editor.insert_tab();
                }
                return TuiLoopAction::Continue;
            }
            (KeyCode::BackTab, _) => {
                if app.editor.has_non_empty_selection() {
                    let _ = app.editor.indent_lines(false);
                } else {
                    app.active_pane = app.active_pane.next();
                }
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('f' | 'F'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                app.editor.open_find_bar();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('h' | 'H'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                app.editor.open_replace_bar();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('g' | 'G'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                app.editor.open_goto_bar();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(3), mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app.editor.select_all_find_matches_as_cursors();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(3), mods) if mods.contains(KeyModifiers::SHIFT) => {
                let _ = app.editor.find_prev_match();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(3), _) => {
                let _ = app.editor.find_next_match();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Left, mods)
                if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let _ = app
                    .editor
                    .move_horizontal(false, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Right, mods)
                if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let _ = app
                    .editor
                    .move_horizontal(true, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Up, mods) if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                let _ = app
                    .editor
                    .move_vertical(false, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Down, mods)
                if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let _ = app
                    .editor
                    .move_vertical(true, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Home, mods)
                if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let _ = app
                    .editor
                    .move_line_boundary(false, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::End, mods) if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                let _ = app
                    .editor
                    .move_line_boundary(true, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Enter, mods)
                if !mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let _ = app.editor.insert_newline();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Backspace, KeyModifiers::NONE) => {
                let _ = app.editor.backspace();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Delete, KeyModifiers::NONE) => {
                let _ = app.editor.delete_forward();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('s' | 'S'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                if let Some(root) = workspace_root {
                    match app.editor.save_to_disk(root) {
                        Ok(bytes) => {
                            app.push_chat_line(&format!(
                                "[editor] saved {} ({bytes} bytes)",
                                app.editor.rel_path
                            ));
                        }
                        Err(e) => {
                            app.editor.status_message = format!("Save failed: {e}");
                            app.push_chat_line(&format!("[editor] save failed: {e}"));
                        }
                    }
                } else {
                    app.editor.status_message = "No workspace directory configured.".to_owned();
                    app.push_chat_line("[editor] No workspace directory configured.");
                }
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('a'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                app.editor.select_all();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('l' | 'L'), mods)
                if mods.contains(KeyModifiers::CONTROL) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.session.cursors.split_selection_into_lines(
                    &app.editor.session.buffer,
                    srx_editor::MAX_MULTI_CURSOR_LIMIT,
                );
                let count = app.editor.session.cursors.selections.len();
                app.editor.status_message = format!("Cursors: {count}");
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('z'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.undo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('y'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.redo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('u' | 'U'), mods)
                if mods.contains(KeyModifiers::CONTROL) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.soft_redo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('u'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.soft_undo();
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(2), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let line = app.editor.current_line();
                let _ = app.editor.toggle_bookmark(line);
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(2), mods) if mods.contains(KeyModifiers::SHIFT) => {
                let cur = app.editor.current_line();
                if let Some(ln) = app.editor.prev_bookmark(cur) {
                    let _ = app.editor.goto_compound(&format!(":{}:1", ln + 1));
                }
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(2), _) => {
                let cur = app.editor.current_line();
                if let Some(ln) = app.editor.next_bookmark(cur) {
                    let _ = app.editor.goto_compound(&format!(":{}:1", ln + 1));
                } else {
                    app.editor.status_message = "No bookmarks in active document.".to_owned();
                }
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('d'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.add_next_occurrence();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('d' | 'D'), mods)
                if mods.contains(KeyModifiers::CONTROL) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.duplicate_line_or_selection();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('k' | 'K'), mods)
                if mods.contains(KeyModifiers::CONTROL) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.delete_line();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('/'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.toggle_line_comment();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char(']'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.indent_lines(true);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('['), mods) if mods.contains(KeyModifiers::CONTROL) => {
                let _ = app.editor.indent_lines(false);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Up, mods)
                if mods.contains(KeyModifiers::ALT) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.add_cursor_vertical(true);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Down, mods)
                if mods.contains(KeyModifiers::ALT) && mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.add_cursor_vertical(false);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Up, mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app.editor.swap_lines(true);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Down, mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app.editor.swap_lines(false);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('j' | 'J'), mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app.editor.join_lines();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('c'), mods)
                if mods.contains(KeyModifiers::ALT) && !mods.contains(KeyModifiers::CONTROL) =>
            {
                let _ = app.editor.copy_selection();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('x'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.cut_selection();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('v'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.paste_clipboard();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('k'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                let _ = app.editor.pending_chord.feed("Ctrl+K", now_ms, true);
                app.editor.status_message =
                    "Chord: Ctrl+K — D skip, U upper, L lower, K del EOL, Backspace del BOL, V paste history."
                        .to_owned();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('l'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.expand_selection_to_line();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('m'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.jump_to_matching_bracket(false);
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char('t'), mods)
                if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::SHIFT) =>
            {
                let _ = app.editor.transpose();
                return TuiLoopAction::Continue;
            }
            (KeyCode::Left, mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app
                    .editor
                    .move_word(false, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::Right, mods) if mods.contains(KeyModifiers::ALT) => {
                let _ = app
                    .editor
                    .move_word(true, mods.contains(KeyModifiers::SHIFT));
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(9), KeyModifiers::NONE) => {
                let _ = app.editor.sort_lines(srx_editor::LinePermuteOp::SortAsc);
                return TuiLoopAction::Continue;
            }
            (KeyCode::F(11), mods) if mods.contains(KeyModifiers::SHIFT) => {
                app.editor.distraction_free = !app.editor.distraction_free;
                app.zen_mode = app.editor.distraction_free;
                return TuiLoopAction::Continue;
            }
            (KeyCode::Char(c), mods)
                if !mods.contains(KeyModifiers::CONTROL)
                    && !mods.contains(KeyModifiers::ALT)
                    && !c.is_control()
                    && !crate::app::is_bidi_control(c) =>
            {
                let _ = app.editor.insert_char(c);
                return TuiLoopAction::Continue;
            }
            _ => {}
        }
    }

    match (key.code, key.modifiers) {
        (KeyCode::Char('q'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            return TuiLoopAction::Quit;
        }
        (KeyCode::Char('c' | 'C'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            if app.live_chat.is_some() {
                if let Some(b) = bridge
                    && let Some(sid) = app
                        .live_chat
                        .as_ref()
                        .map(|live| live.session_id.as_str())
                        .filter(|sid| !sid.is_empty())
                        .or(app.active_chat_session_id.as_deref())
                {
                    let _ = b.interrupt_chat(sid);
                }
                app.push_chat_line("[turn] Cancel requested.");
                return TuiLoopAction::Continue;
            }
            return TuiLoopAction::Quit;
        }
        (KeyCode::Char('k'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            app.dismiss_canvas_turn0_hint();
            app.open_leader();
        }
        (KeyCode::Char('p'), mods) if mods.contains(KeyModifiers::CONTROL) => {
            app.dismiss_canvas_turn0_hint();
            app.picker = Some(crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::CommandPalette,
                &app.sessions,
            ));
        }
        (KeyCode::Char('j'), mods)
            if mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::ALT) =>
        {
            if app.composer.buffer.len() < MAX_COMPOSER_BUF_BYTES {
                app.composer.insert_typed_char('\n');
            } else {
                notify_composer_limit(app);
            }
        }
        (KeyCode::Enter, mods)
            if app.kkp_enabled
                && mods.contains(KeyModifiers::SHIFT)
                && !mods.contains(KeyModifiers::ALT) =>
        {
            if app.composer.buffer.len() < MAX_COMPOSER_BUF_BYTES {
                app.composer.insert_typed_char('\n');
            } else {
                notify_composer_limit(app);
            }
        }
        (KeyCode::Tab, KeyModifiers::NONE) => {
            let buf = app.composer.buffer.clone();
            if app.composer.slash_popup_open
                && !app.composer.vim_normal_mode
                && buf.starts_with('/')
                && !buf.chars().any(char::is_whitespace)
            {
                let hits = crate::antigravity::slash_completions_with_commands(
                    &buf,
                    &app.discovered_skills,
                    &app.discovered_commands,
                );
                if let Some((first_cmd, _)) = hits.first() {
                    app.composer.buffer = format!("{first_cmd} ");
                    app.composer.slash_popup_open = false;
                    return TuiLoopAction::Continue;
                }
            } else if let Some(at_pos) = buf.rfind('@')
                && !buf[at_pos..].contains(' ')
            {
                let q = &buf[at_pos + 1..];
                let mentions = crate::antigravity::mention_completions(
                    q,
                    &app.workspace_files,
                    &app.sessions,
                    &["AGENTS.md".to_owned()],
                    &[],
                );
                if let Some(first) = mentions.first() {
                    app.composer.buffer = format!("{}{} ", &buf[..at_pos], first.insert_text);
                    return TuiLoopAction::Continue;
                }
            }
            if app.layout_mode == LayoutMode::Minimal {
                let _ = app.toggle_agent_mode();
            } else {
                app.active_pane = app.active_pane.next();
            }
        }
        (KeyCode::BackTab, _) => app.composer.shift_tab(),
        (KeyCode::Enter, mods) if mods.contains(KeyModifiers::ALT) => {
            if let Some(SubmitAction::Steer(text)) = app.composer.submit_steer() {
                app.dismiss_canvas_turn0_hint();
                // The answer shows in the chat pane. A slash command selects its own pane.
                if !text.starts_with('/') {
                    app.active_pane = crate::app::TuiPane::ChatPty;
                }
                if text.starts_with('/') {
                    return dispatch_submitted_line(app, &text, ctx, workspace_root, bridge);
                }
                let prompt = prompt_with_browser_context(&app.browser_context, &text);
                if keep_oversize_prompt(app, &text, &prompt) {
                    return TuiLoopAction::Continue;
                }
                if let Some(b) = bridge {
                    let repo_id = canonical_tui_repo_id(workspace_root);
                    match b.send_chat_prompt_with_options(
                        app.active_chat_session_id.as_deref(),
                        &prompt,
                        srx_proto::InboxDeliveryMode::Steer,
                        false,
                        &app.effective_agent_mode(),
                        Some(app.active_model.as_str()),
                        repo_id.as_deref(),
                    ) {
                        Ok(resp) => {
                            app.browser_context.clear();
                            if resp.assistant_text == "Steered immediately" {
                                app.push_chat_line("Steered immediately");
                            } else {
                                app.push_chat_text(&resp.assistant_text);
                            }
                        }
                        Err(err) => {
                            app.composer.buffer = text;
                            app.push_chat_line(&format!(
                                "[chat error] {err} (message kept in the composer)"
                            ));
                        }
                    }
                } else {
                    app.push_chat_line(&format!("[steer] {text}"));
                }
            }
        }
        (KeyCode::Enter, _) => {
            if let Some(SubmitAction::Queue(text)) = app.composer.submit_queue() {
                return dispatch_submitted_line(app, &text, ctx, workspace_root, bridge);
            }
        }
        (KeyCode::Esc, _) => {
            if app.status_bar_peek_open && app.live_chat.is_none() {
                app.status_bar_peek_open = false;
                return TuiLoopAction::Continue;
            }
            if app.should_show_canvas_turn0_hint() && app.live_chat.is_none() {
                app.dismiss_canvas_turn0_hint();
                return TuiLoopAction::Continue;
            }
            // Like an overlay, another pane closes before Esc reaches a running turn. The
            // distraction-free editor stays: the chat shows no prompt line in that view.
            if app.active_pane != crate::app::TuiPane::ChatPty
                && !app.composer.slash_popup_open
                && !app.zen_mode
            {
                app.active_pane = crate::app::TuiPane::ChatPty;
                return TuiLoopAction::Continue;
            }
            if app.live_chat.is_some() {
                if let Some(b) = bridge
                    && let Some(sid) = app
                        .live_chat
                        .as_ref()
                        .map(|live| live.session_id.as_str())
                        .filter(|sid| !sid.is_empty())
                        .or(app.active_chat_session_id.as_deref())
                {
                    let _ = b.interrupt_chat(sid);
                }
                app.push_chat_line("Quick Check skipped.");
                return TuiLoopAction::Continue;
            }
            if let Some(SubmitAction::CancelTurn) = app.composer.tap_escape() {
                if let Some(b) = bridge
                    && let Some(sid) = app.active_chat_session_id.as_deref()
                {
                    let _ = b.interrupt_chat(sid);
                }
                app.push_chat_line("[turn] Cancel requested. Quick Check skipped.");
            }
        }
        (KeyCode::Backspace, _) => {
            app.composer.backspace();
        }
        (KeyCode::Char('?'), mods)
            if app.composer.buffer.is_empty()
                && !mods.contains(KeyModifiers::CONTROL)
                && !mods.contains(KeyModifiers::ALT) =>
        {
            let _ = app.handle_slash_command("/help", ctx.clone());
        }
        (KeyCode::Char(c), mods)
            if !mods.contains(KeyModifiers::CONTROL)
                && !c.is_control()
                && !crate::app::is_bidi_control(c) =>
        {
            if app.composer.buffer.len().saturating_add(c.len_utf8()) <= MAX_COMPOSER_BUF_BYTES {
                app.composer.insert_typed_char(c);
            } else {
                notify_composer_limit(app);
            }
        }
        _ => {}
    }
    TuiLoopAction::Continue
}

/// Reads a secret line from stdin, masking TTY input with `*` via `crossterm` raw mode.
///
/// Non-TTY callers (pipes/tests) read one bounded UTF-8 line (`<= 8 KiB`) and trim trailing `\r\n`.
pub fn read_masked_secret_line(prompt: &str) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Read, Write};

    const MAX_SECRET_INPUT_BYTES: usize = 8 * 1024;
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        let mut handle = stdin
            .lock()
            .take((MAX_SECRET_INPUT_BYTES as u64).saturating_add(2));
        handle
            .read_line(&mut line)
            .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
        if line.len() > MAX_SECRET_INPUT_BYTES.saturating_add(2) {
            return Err("secret input exceeds 8 KiB limit".to_owned());
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        return Ok(line);
    }

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}").map_err(|e| format!("write prompt: {e}"))?;
    stderr.flush().map_err(|e| format!("flush prompt: {e}"))?;

    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    let _guard = RawModeGuard;
    let mut secret = String::new();
    loop {
        match event::read().map_err(|e| format!("read key event: {e}"))? {
            Event::Key(key) => match (key.code, key.modifiers) {
                (KeyCode::Enter, _) => {
                    let _ = write!(stderr, "\r\n");
                    let _ = stderr.flush();
                    return Ok(secret);
                }
                (KeyCode::Esc, _) => {
                    let _ = write!(stderr, "\r\n");
                    let _ = stderr.flush();
                    return Err("cancelled by operator".to_owned());
                }
                (KeyCode::Char('c'), mods) if mods.contains(KeyModifiers::CONTROL) => {
                    let _ = write!(stderr, "\r\n");
                    let _ = stderr.flush();
                    return Err("cancelled by operator".to_owned());
                }
                (KeyCode::Backspace, _) => {
                    if secret.pop().is_some() {
                        let _ = write!(stderr, "\x08 \x08");
                        let _ = stderr.flush();
                    }
                }
                (KeyCode::Char(c), mods)
                    if !mods.contains(KeyModifiers::CONTROL)
                        && !c.is_control()
                        && secret.len().saturating_add(c.len_utf8()) <= MAX_SECRET_INPUT_BYTES =>
                {
                    secret.push(c);
                    let _ = write!(stderr, "*");
                    let _ = stderr.flush();
                }
                _ => {}
            },
            Event::Paste(text) => {
                for c in text.chars() {
                    if !c.is_control()
                        && secret.len().saturating_add(c.len_utf8()) <= MAX_SECRET_INPUT_BYTES
                    {
                        secret.push(c);
                        let _ = write!(stderr, "*");
                    }
                }
                let _ = stderr.flush();
            }
            _ => {}
        }
    }
}

/// Warns once that the composer is full, so a held key or repeated paste does not spam chat.
fn notify_composer_limit(app: &mut TuiApp) {
    if !app.composer.limit_notified {
        app.composer.limit_notified = true;
        app.push_chat_line(&format!(
            "[composer] limit reached: {} KiB. Send or delete text before adding more.",
            MAX_COMPOSER_BUF_BYTES / 1024
        ));
    }
}

/// Inserts a bracketed paste into the focused surface, the way a typed character goes.
///
/// Before bracketed paste was enabled this never ran, so a paste arrived as
/// keystrokes routed by `handle_key_event`. The routing here matches that
/// order: the picker query, then the outliner, then the editor, then the chat
/// composer. A paste never submits; the composer keeps the text for the user.
/// A paste that would overflow the composer is refused whole with a notice, so
/// a large paste is never cut without notice.
pub fn handle_paste_event(app: &mut TuiApp, raw: &str) {
    if app.has_open_approval() || app.report_modal.is_some() {
        return;
    }
    // A terminal sends each line break of a paste as a carriage return.
    let clean = app.scrub_text(&raw.replace("\r\n", "\n").replace('\r', "\n"));
    if let Some(p) = app.picker.as_mut() {
        // The picker query is a single-line fuzzy filter.
        for ch in clean.chars() {
            if ch != '\n' && ch != '\t' {
                p.query.push(ch);
            }
        }
        p.selected = 0;
        return;
    }
    let composer_free = app.composer.buffer.is_empty() && !app.leader_hud.active;
    if composer_free && app.outliner.active && app.overlay == crate::app::TuiOverlay::None {
        // A newline starts a new block, as `Enter` does in the outliner.
        for ch in clean.chars() {
            if ch == '\n' {
                let _ = app.outliner.split_or_insert_block();
            } else {
                let _ = app.outliner.insert_char_in_focused_block(ch);
            }
        }
    } else if composer_free && app.active_pane == crate::app::TuiPane::Editor {
        let _ = app.editor.paste_at_cursors(&clean);
    } else {
        let paste_len = clean.len();
        if !app
            .composer
            .insert_pasted_text(&clean, MAX_COMPOSER_BUF_BYTES)
        {
            let free = MAX_COMPOSER_BUF_BYTES.saturating_sub(app.composer.buffer.len());
            app.push_chat_line(&format!(
                "[composer] paste of {paste_len} bytes does not fit the {} KiB limit ({free} bytes free); nothing inserted.",
                MAX_COMPOSER_BUF_BYTES / 1024
            ));
        }
    }
}

fn handle_picker_modal_key(
    app: &mut TuiApp,
    key: KeyEvent,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    match key.code {
        KeyCode::Esc => {
            app.picker = None;
        }
        KeyCode::Down | KeyCode::Tab => {
            if let Some(p) = app.picker.as_mut() {
                p.select_next();
            }
        }
        KeyCode::Up | KeyCode::BackTab => {
            if let Some(p) = app.picker.as_mut() {
                p.select_prev();
            }
        }
        KeyCode::Backspace => {
            if let Some(p) = app.picker.as_mut() {
                p.query.pop();
                p.selected = 0;
            }
        }
        KeyCode::Enter => {
            let selection = app
                .picker
                .take()
                .and_then(|p| p.confirm().map(|id| (p.kind, id)));
            if let Some((kind, id)) = selection {
                match kind {
                    crate::opencode::PickerKind::CommandPalette => {
                        return dispatch_submitted_line(app, &id, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::ThemePicker => {
                        let cmd = format!("/theme {id}");
                        return dispatch_submitted_line(app, &cmd, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::ModelPicker => {
                        let cmd = format!("/model {id}");
                        return dispatch_submitted_line(app, &cmd, ctx, workspace_root, bridge);
                    }
                    crate::opencode::PickerKind::AgentPicker => {
                        app.active_mode = id;
                    }
                    _ => {}
                }
            }
        }
        KeyCode::Char(c)
            if !key.modifiers.contains(KeyModifiers::CONTROL)
                && !c.is_control()
                && !crate::app::is_bidi_control(c) =>
        {
            if let Some(p) = app.picker.as_mut() {
                p.query.push(c);
                p.selected = 0;
            }
        }
        _ => {}
    }
    TuiLoopAction::Continue
}

fn refresh_context_overlay(app: &mut TuiApp, bridge: Option<&DaemonBridge>) {
    if let Some(b) = bridge
        && let Ok(u) = b.usage_summary()
    {
        app.usage = Some(u);
    }
    let mut segments = Vec::new();
    let (prompt_tokens, completion_tokens) = app
        .usage
        .as_ref()
        .map(|u| (u.prompt_tokens, u.completion_tokens))
        .unwrap_or((0, 0));
    if prompt_tokens > 0 {
        segments.push(crate::app::ContextSegment {
            kind: crate::app::ContextSegmentKind::SystemPrompt,
            label: "Session Prompt".to_owned(),
            bytes: prompt_tokens.saturating_mul(4),
            tokens: prompt_tokens,
        });
    }
    if completion_tokens > 0 {
        segments.push(crate::app::ContextSegment {
            kind: crate::app::ContextSegmentKind::Memory,
            label: "Session Completion".to_owned(),
            bytes: completion_tokens.saturating_mul(4),
            tokens: completion_tokens,
        });
    }
    if prompt_tokens == 0
        && completion_tokens == 0
        && let Some(b) = bridge
        && let Some(sid) = app.active_chat_session_id.as_deref()
        && let Ok(detail) = b.get_chat_session(sid)
    {
        let bytes = detail
            .nodes
            .iter()
            .map(|n| n.content.len() as u64)
            .fold(0u64, u64::saturating_add);
        if bytes > 0 {
            segments.push(crate::app::ContextSegment {
                kind: crate::app::ContextSegmentKind::Memory,
                label: "Session Transcript".to_owned(),
                bytes,
                tokens: bytes.div_ceil(4),
            });
        }
    }
    if segments.is_empty() && !app.chat_lines.is_empty() {
        let bytes = app
            .chat_lines
            .iter()
            .map(|l| l.len() as u64)
            .fold(0u64, u64::saturating_add);
        if bytes > 0 {
            segments.push(crate::app::ContextSegment {
                kind: crate::app::ContextSegmentKind::Memory,
                label: "Chat Transcript".to_owned(),
                bytes,
                tokens: bytes.div_ceil(4),
            });
        }
    }
    app.context_overlay.segments = segments;
}

/// Makes `session_id` the active chat. A running turn of another chat goes on in `srxd`,
/// but the app stops waiting for it, so its text and the next prompt do not mix.
fn select_chat_session(app: &mut TuiApp, session_id: &str) {
    if app
        .live_chat
        .as_ref()
        .is_some_and(|live| live.session_id != session_id)
    {
        app.live_chat = None;
    }
    app.active_chat_session_id = Some(session_id.to_owned());
}

fn apply_agent_mode_reply(
    app: &mut TuiApp,
    canonical: &str,
    record: &srx_proto::ChatSessionRecord,
) {
    app.active_chat_session_id = Some(record.session_id.clone());
    app.active_mode = if record.agent_mode.trim().is_empty() {
        canonical.to_owned()
    } else {
        record.agent_mode.clone()
    };
    app.push_chat_line(&format!(
        "[agent] mode={} session={}",
        app.scrub_text(&app.active_mode),
        app.scrub_text(&record.session_id)
    ));
}

/// Dispatches a submitted composer line (plain prompt or slash command) into `app` and `bridge`.
fn resolve_active_chat_session<'a>(
    app: &TuiApp,
    rows: &'a [srx_proto::ChatSessionRecord],
) -> Option<&'a srx_proto::ChatSessionRecord> {
    if let Some(active) = app.active_chat_session_id.as_deref()
        && let Some(found) = rows.iter().find(|r| r.session_id == active)
    {
        return Some(found);
    }
    rows.first()
}

fn validate_blob_filter(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err("invalid filter name");
    }
    Ok(clean.to_owned())
}

fn validate_blob_stop_id(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err("invalid stop id");
    }
    Ok(clean.to_owned())
}

fn validate_blob_explain_target(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 2048
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err("invalid explain target");
    }
    Ok(clean.to_owned())
}

/// Dispatches `/blobs [status [name] | stop <id> | explain <target>]` against `srxd`.
pub fn dispatch_blobs_command(app: &mut TuiApp, arg: &str, bridge: Option<&DaemonBridge>) {
    let Some(b) = bridge else {
        app.push_chat_line("[blobs] Standalone mode (no --state-dir configured).");
        return;
    };
    #[cfg(not(unix))]
    {
        let _ = (b, arg);
        app.push_chat_line("[blobs] Blob IPC is unavailable on this platform.");
    }
    #[cfg(unix)]
    {
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            render_blob_status_into_app(app, b, None);
            return;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let sub = parts.next().unwrap_or("");
        let rest = parts.next().map(str::trim).unwrap_or("");
        match sub {
            "status" => {
                let filter = if rest.is_empty() {
                    None
                } else {
                    match validate_blob_filter(rest) {
                        Ok(clean) => Some(clean),
                        Err(msg) => {
                            app.push_chat_line(&format!("[blobs] {msg}"));
                            return;
                        }
                    }
                };
                render_blob_status_into_app(app, b, filter);
            }
            "stop" => match validate_blob_stop_id(rest) {
                Ok(id) => match b.blob_stop(id.clone()) {
                    Ok(_) => {
                        app.push_chat_line(&format!("[blobs] stopped {id}"));
                        if let Ok(view) = b.blob_status(None, app.airgap_view.egress_tier) {
                            app.set_blob_view(view);
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
                },
                Err(msg) => app.push_chat_line(&format!("[blobs] {msg}")),
            },
            "explain" => match validate_blob_explain_target(rest) {
                Ok(target) => match b.blob_explain(target) {
                    Ok(view) => {
                        app.push_chat_line(&format!(
                            "[blobs] explain {}: allowed={} tier={:?} stripped_hints={} reason={}",
                            view.target,
                            view.allowed,
                            view.egress_tier,
                            view.stripped_hints,
                            view.reason
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
                },
                Err(msg) => app.push_chat_line(&format!("[blobs] {msg}")),
            },
            _ => app.push_chat_line(
                "[blobs] usage: /blobs [status [name] | stop <id> | explain <target>]",
            ),
        }
    }
}

#[cfg(unix)]
fn render_blob_status_into_app(app: &mut TuiApp, bridge: &DaemonBridge, filter: Option<String>) {
    match bridge.blob_status(filter, app.airgap_view.egress_tier) {
        Ok(view) => {
            let suffix = if view.truncated { " (truncated)" } else { "" };
            app.push_chat_line(&format!(
                "[blobs] active={} downloading={} seeding={} tier={:?}{suffix}",
                view.active_count, view.transferring_count, view.seeding_count, view.egress_tier
            ));
            for row in view.entries.iter().take(8) {
                app.push_chat_line(&format!(
                    "[blobs] {} ({:?}/{:?}) {}% peers={} root={}",
                    row.name,
                    row.mode,
                    row.state,
                    row.progress_bps / 100,
                    row.peers,
                    row.root_short
                ));
            }
            app.set_blob_view(view);
        }
        Err(e) => app.push_chat_line(&format!("[blobs] {e}")),
    }
}

fn validate_tui_machine_add(
    label: &str,
    transport: &str,
    host: &str,
) -> Option<(String, String, String)> {
    let has_bad = |s: &str| {
        s.chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    };
    let label = label.trim();
    let transport = transport.trim().to_ascii_lowercase();
    let host = host.trim();
    if label.is_empty()
        || label.chars().count() > 64
        || label.starts_with('-')
        || has_bad(label)
        || !matches!(transport.as_str(), "ssh" | "wsl" | "relay" | "iroh")
        || host.is_empty()
        || host.chars().count() > 253
        || host.starts_with('-')
        || host.chars().any(char::is_whitespace)
        || has_bad(host)
    {
        return None;
    }
    Some((label.to_owned(), transport, host.to_owned()))
}

fn has_unsafe_tui_field_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
}

fn validate_tui_session_move_target(raw: &str) -> Result<String, &'static str> {
    let repo = raw.trim();
    if repo.is_empty()
        || repo.chars().count() > 96
        || repo.starts_with('-')
        || repo.contains("..")
        || repo.contains('/')
        || repo.contains('\\')
        || repo.chars().any(char::is_whitespace)
        || has_unsafe_tui_field_char(raw)
    {
        return Err("invalid target_repo_id");
    }
    Ok(repo.to_owned())
}

fn validate_tui_session_title(raw: &str) -> Result<String, &'static str> {
    let title = raw.trim();
    if title.is_empty() || title.chars().count() > 200 || has_unsafe_tui_field_char(raw) {
        return Err("session title must be 1 to 200 safe characters");
    }
    Ok(title.to_owned())
}

fn validate_tui_voice_transcript(raw: &str) -> Result<String, &'static str> {
    let tx = raw.trim();
    if tx.is_empty() || tx.len() > 4_096 {
        return Err("voice transcript must be 1 to 4096 bytes");
    }
    Ok(tx.to_owned())
}

fn validate_tui_pair_surface(raw: &str) -> Result<String, &'static str> {
    let surface = raw.trim();
    if has_unsafe_tui_field_char(raw)
        || surface.is_empty()
        || surface.len() > 32
        || !surface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("pair surface must be 1 to 32 ASCII [A-Za-z0-9._-] characters");
    }
    Ok(surface.to_owned())
}

fn validate_tui_opencode_id(raw: &str) -> Result<String, &'static str> {
    let id = raw.trim();
    if id.is_empty()
        || id.chars().count() > 128
        || id.chars().any(char::is_whitespace)
        || has_unsafe_tui_field_char(raw)
    {
        return Err("identifier must be 1 to 128 safe non-whitespace characters");
    }
    Ok(id.to_owned())
}

fn validate_tui_pin_ids(ids: &[&str]) -> Result<Vec<String>, &'static str> {
    if ids.len() > 128 {
        return Err("too many pinned sessions (max 128)");
    }
    let mut out = Vec::with_capacity(ids.len());
    for raw in ids {
        out.push(validate_tui_opencode_id(raw)?);
    }
    Ok(out)
}

fn canonical_session_agent_mode(mode: &str) -> Option<String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "build" => Some("Build".to_owned()),
        "plan" => Some("Plan".to_owned()),
        "general" => Some("General".to_owned()),
        "explore" => Some("Explore".to_owned()),
        "orchestrator" | "orch" => Some("Orchestrator".to_owned()),
        _ => None,
    }
}

fn apply_cleared_session(app: &mut TuiApp, record: &srx_proto::ChatSessionRecord) {
    app.live_chat = None;
    app.active_chat_session_id = Some(record.session_id.clone());
    if !record.agent_mode.trim().is_empty() {
        app.active_mode = record.agent_mode.clone();
    }
    app.push_chat_line(&format!(
        "[clear] active session {} ({})",
        app.scrub_text(&record.session_id),
        app.scrub_text(&app.active_mode)
    ));
}

fn write_tui_session_export(
    workspace_root: Option<&Path>,
    raw_arg: &str,
    session_id: &str,
    exp: &srx_proto::ChatSessionExportResp,
) -> Result<PathBuf, String> {
    let trimmed = raw_arg.trim();
    if has_unsafe_tui_field_char(trimmed) {
        return Err("export path contains control or invisible characters".to_owned());
    }
    let target = if trimmed.is_empty() {
        let short: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(8)
            .collect();
        let stem = if short.is_empty() {
            "session"
        } else {
            short.as_str()
        };
        workspace_root
            .unwrap_or_else(|| Path::new("."))
            .join(format!("srx-export-{stem}.json"))
    } else {
        let p = Path::new(trimmed);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("export path must not contain '..'".to_owned());
        }
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace_root.unwrap_or_else(|| Path::new(".")).join(p)
        }
    };
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match std::fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err("export parent directory must not be a symlink".to_owned());
        }
        Ok(_) => {}
        Err(e) => return Err(format!("export parent directory unavailable: {e}")),
    }
    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("export target must be a regular non-symlink file".to_owned());
    }
    let text = serde_json::to_string_pretty(exp).map_err(|e| e.to_string())?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<(), String> {
        let mut file = srx_sys::open_new_file_nofollow(&tmp_path, 0o600, "chat export")
            .map_err(|e| e.to_string())?;
        use std::io::Write as _;
        file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, "chat export");
        return Err(err);
    }
    if let Err(err) = srx_sys::rename_nofollow(&tmp_path, &target, "chat export") {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, "chat export");
        return Err(err.to_string());
    }
    Ok(target)
}

fn validate_tui_session_import(
    snap: &srx_proto::ChatSessionExportResp,
) -> Result<(), &'static str> {
    if snap.schema_version != 1 {
        return Err("unsupported session export schema_version");
    }
    if snap.nodes.len() > 1_024 {
        return Err("imported session exceeds 1024 node cap");
    }
    let repo = snap.session.repo_id.trim();
    if repo.is_empty()
        || repo.chars().count() > 256
        || repo.contains("..")
        || has_unsafe_tui_field_char(&snap.session.repo_id)
    {
        return Err("imported session repo_id is invalid");
    }
    if has_unsafe_tui_field_char(&snap.session.agent_mode)
        || !matches!(
            snap.session.agent_mode.trim().to_ascii_lowercase().as_str(),
            "build" | "plan" | "general" | "explore" | "orchestrator" | "orch"
        )
    {
        return Err("imported session agent_mode is invalid");
    }
    let hash = snap.sha256_hex.trim();
    if hash.len() != 64
        || has_unsafe_tui_field_char(&snap.sha256_hex)
        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("imported session sha256_hex is invalid");
    }
    for node in &snap.nodes {
        if has_unsafe_tui_field_char(&node.role)
            || !matches!(
                node.role.trim().to_ascii_lowercase().as_str(),
                "user" | "assistant" | "system" | "tool"
            )
        {
            return Err("imported node role is invalid");
        }
        if node.content.len() > 256 * 1024 {
            return Err("imported node content exceeds 256 KiB cap");
        }
    }
    Ok(())
}

fn validate_tui_auth_ident(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if has_unsafe_tui_field_char(raw)
        || trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("auth identifier must be 1 to 64 ASCII [A-Za-z0-9._:-] characters");
    }
    Ok(trimmed.to_owned())
}

fn validate_tui_keyring_ref(raw: &str) -> Result<String, &'static str> {
    if has_unsafe_tui_field_char(raw) {
        return Err("keyring_ref contains invalid characters");
    }
    let trimmed = raw.trim();
    if trimmed.chars().count() > 256
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains("..")
    {
        return Err("credentials must use keychain://<service>/<account> references only");
    }
    let Some(rest) = trimmed.strip_prefix("keychain://") else {
        return Err("credentials must use keychain://<service>/<account> references only");
    };
    let Some((svc, acct)) = rest.split_once('/') else {
        return Err("credentials must use keychain://<service>/<account> references only");
    };
    if svc.is_empty() || acct.is_empty() || acct.contains('/') {
        return Err("credentials must use keychain://<service>/<account> references only");
    }
    Ok(trimmed.to_owned())
}

fn validate_tui_diff_comment_body(raw: &str) -> Result<String, &'static str> {
    if raw
        .chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || srx_policy::is_invisible_format(c))
    {
        return Err("diff comment body contains invalid control or invisible characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4_096 {
        return Err("diff comment body must be 1 to 4096 bytes");
    }
    Ok(trimmed.to_owned())
}

fn validate_tui_search_needle(raw: &str) -> Result<String, &'static str> {
    if has_unsafe_tui_field_char(raw) {
        return Err("search query contains invalid characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 256 {
        return Err("search query must be 1 to 256 safe characters");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_tui_machine_label(raw: &str) -> Result<String, &'static str> {
    if has_unsafe_tui_field_char(raw) {
        return Err("machine label contains invalid characters");
    }
    let label = raw.trim();
    if label.is_empty()
        || label.chars().count() > 64
        || label.starts_with('-')
        || label.chars().any(char::is_whitespace)
    {
        return Err("machine label must be 1 to 64 safe non-flag non-whitespace characters");
    }
    Ok(label.to_owned())
}

pub fn sanitize_tui_diff_comment_path(raw: &str) -> Option<String> {
    let mut trimmed = raw.trim();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains('\0') {
        return None;
    }
    let path = Path::new(trimmed);
    if path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn refresh_tui_outliner_context(
    app: &mut TuiApp,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) {
    let (Some(b), Some(root)) = (bridge, workspace_root) else {
        return;
    };
    let vault_root = root.display().to_string();
    if let Ok(pages) = b.graph_page_list(&srx_proto::GraphPageListReq {
        vault_root: vault_root.clone(),
        namespace_prefix: None,
        cursor: None,
        limit: 64,
    }) {
        app.outliner.page_list = pages.pages;
    }
    let slug = app.outliner.active_slug.clone();
    if slug.is_empty() {
        return;
    }
    if let Ok(bl) = b.graph_backlinks(&srx_proto::GraphBacklinksReq {
        vault_root: vault_root.clone(),
        target_slug: slug.clone(),
        include_unlinked: app.outliner.include_unlinked,
        cursor: None,
        limit: 64,
    }) {
        app.outliner.backlinks = bl.hits;
    }
    if let Ok(nb) = b.graph_neighbors(&srx_proto::GraphNeighborsReq {
        vault_root,
        center_slug: slug.clone(),
        depth: 2,
        cursor: None,
        limit: 64,
    }) {
        app.outliner.neighbors = Some(srx_kit::NeighborTreeModel::from_proto(&nb, slug, 2));
    }
}

/// Returns `true` when the first `/schedule` argument has the outliner planning form.
///
/// The planning form is `clear` or a `YYYY-MM-DD` token, which `set_block_planning_edit`
/// validates. Other arguments go to the scheduler (`list`, `create`, `toggle`, `run`, `delete`).
fn is_outliner_planning_arg(rest: &str) -> bool {
    let Some(first) = rest.split_whitespace().next() else {
        return false;
    };
    if first.eq_ignore_ascii_case("clear") {
        return true;
    }
    let mut parts = first.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(y), Some(m), Some(d), None) if y.len() == 4 && m.len() == 2 && d.len() == 2
    )
}

/// Holds a browser selection for the next prompt and shows it in chat, tagged untrusted.
fn attach_browser_selection(app: &mut TuiApp, sel: &srx_proto::BrowserSelectionPayload) {
    let framed = sel.chat_context();
    let held: usize = app.browser_context.iter().map(|f| f.len() + 2).sum();
    if held.saturating_add(framed.len()) > srx_proto::MAX_PENDING_WEB_CONTEXT_BYTES {
        app.push_chat_line(
            "[browser] not added: too much page content waits. Send it or use /browser drop.",
        );
        return;
    }
    for line in framed.lines() {
        app.push_chat_line(line);
    }
    app.push_chat_line("[browser] added as untrusted content. It goes with your next message.");
    app.browser_context.push(framed);
}

/// Returns `text` with the waiting browser selections in front of it.
fn prompt_with_browser_context(context: &[String], text: &str) -> String {
    if context.is_empty() {
        return text.to_owned();
    }
    format!("{}\n\n{text}", context.join("\n\n"))
}

/// Keeps `text` in the composer and returns `true` when `prompt` is too large to send.
///
/// The prompt is JSON-escaped into a client frame capped at `INLINE_PAYLOAD_CAP`
/// (64 KiB). Escaping can roughly double a prompt full of quotes or newlines, so a
/// 48 KiB message can still overflow the frame. Refuse an oversize prompt, keep it
/// in the composer, and tell the user, rather than losing it to a failed send.
fn keep_oversize_prompt(app: &mut TuiApp, text: &str, prompt: &str) -> bool {
    let escaped_len = serde_json::to_string(prompt)
        .map(|s| s.len())
        .unwrap_or_else(|_| prompt.len());
    let send_budget = srx_proto::INLINE_PAYLOAD_CAP.saturating_sub(COMPOSER_SEND_RESERVE_BYTES);
    if escaped_len <= send_budget {
        return false;
    }
    app.composer.buffer = text.to_owned();
    app.push_chat_line(&format!(
        "[composer] message is {} bytes ({escaped_len} after escaping), over the {} KiB send limit; kept in the composer. Shorten it or send less.",
        prompt.len(),
        srx_proto::INLINE_PAYLOAD_CAP / 1024
    ));
    true
}

pub fn dispatch_submitted_line(
    app: &mut TuiApp,
    text: &str,
    ctx: &PathRedactionContext,
    workspace_root: Option<&Path>,
    bridge: Option<&DaemonBridge>,
) -> TuiLoopAction {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return TuiLoopAction::Continue;
    }
    app.dismiss_canvas_turn0_hint();
    if !trimmed.starts_with('/') {
        // The answer shows in the chat pane.
        app.active_pane = crate::app::TuiPane::ChatPty;
        let typed = trimmed;
        let prompt = prompt_with_browser_context(&app.browser_context, typed);
        let trimmed = prompt.as_str();
        if keep_oversize_prompt(app, text, trimmed) {
            return TuiLoopAction::Continue;
        }
        app.push_chat_line(&format!("> {typed}"));
        app.chat_scroll_to_bottom();
        if let Some(b) = bridge {
            let attached = std::mem::take(&mut app.browser_context);
            if app.live_chat.is_some() {
                let repo_id = canonical_tui_repo_id(workspace_root);
                match b.send_chat_prompt_with_options(
                    app.active_chat_session_id.as_deref(),
                    trimmed,
                    srx_proto::InboxDeliveryMode::Steer,
                    false,
                    &app.effective_agent_mode(),
                    Some(app.active_model.as_str()),
                    repo_id.as_deref(),
                ) {
                    Ok(resp) => app.push_chat_text(&resp.assistant_text),
                    Err(err) => {
                        app.composer.buffer = text.to_owned();
                        app.browser_context = attached;
                        app.push_chat_line(&format!(
                            "[chat error] {err} (message kept in the composer)"
                        ));
                    }
                }
            } else {
                start_live_chat(app, b, workspace_root, trimmed);
            }
        }
        return TuiLoopAction::Continue;
    }
    let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim()),
        None => (trimmed, ""),
    };

    if let Some(fwd) = crate::antigravity::classify_slash_forward(trimmed, &app.discovered_skills) {
        let (mode, prompt) = match fwd {
            crate::antigravity::SlashForward::Plan(p) => ("Plan".to_owned(), p),
            crate::antigravity::SlashForward::Fast(p) => ("Fast".to_owned(), p),
            crate::antigravity::SlashForward::Skill { prompt: p, .. } => {
                (app.active_mode.clone(), p)
            }
        };
        app.active_pane = crate::app::TuiPane::ChatPty;
        if keep_oversize_prompt(app, text, &prompt) {
            return TuiLoopAction::Continue;
        }
        app.active_mode = mode.clone();
        app.push_chat_line(&format!("> {trimmed}"));
        app.chat_scroll_to_bottom();
        if let Some(b) = bridge {
            let repo_id = canonical_tui_repo_id(workspace_root);
            match b.send_chat_prompt_with_options(
                app.active_chat_session_id.as_deref(),
                &prompt,
                srx_proto::InboxDeliveryMode::Steer,
                false,
                &app.effective_agent_mode(),
                Some(app.active_model.as_str()),
                repo_id.as_deref(),
            ) {
                Ok(resp) => app.push_chat_text(&resp.assistant_text),
                Err(err) => {
                    app.composer.buffer = text.to_owned();
                    app.push_chat_line(&format!(
                        "[chat error] {err} (message kept in the composer)"
                    ));
                }
            }
        }
        return TuiLoopAction::Continue;
    }

    match cmd {
        "/editor" => {
            app.outliner.active = false;
            app.active_pane = crate::app::TuiPane::Editor;
            if rest == "split" {
                app.editor.split_enabled = !app.editor.split_enabled;
                app.push_chat_line(&format!("[editor] split={}", app.editor.split_enabled));
            } else if !rest.is_empty() {
                if let Some(root) = workspace_root {
                    match crate::editor::TuiEditorState::open_workspace_file(root, rest) {
                        Ok(opened) => {
                            let rel = opened.rel_path.clone();
                            app.editor = opened;
                            app.push_chat_line(&format!("[editor] opened {rel}"));
                        }
                        Err(e) => {
                            app.push_chat_line(&format!("[editor] {e}"));
                        }
                    }
                } else {
                    app.push_chat_line("[editor] No workspace directory configured.");
                }
            } else {
                app.push_chat_line(&format!("[editor] active={}", app.editor.rel_path));
            }
            return TuiLoopAction::Continue;
        }
        "/save" => {
            if let Some(root) = workspace_root {
                match app.editor.save_to_disk(root) {
                    Ok(bytes) => {
                        app.push_chat_line(&format!(
                            "[editor] saved {} ({bytes} bytes)",
                            app.editor.rel_path
                        ));
                    }
                    Err(e) => {
                        app.editor.status_message = format!("Save failed: {e}");
                        app.push_chat_line(&format!("[editor] save failed: {e}"));
                    }
                }
            } else {
                app.push_chat_line("[editor] No workspace directory configured.");
            }
            return TuiLoopAction::Continue;
        }
        "/journal" | "/outliner" => {
            if cmd == "/journal" && !rest.is_empty() {
                app.outliner.active = true;
                app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                if let Some(root) = workspace_root {
                    app.outliner.sync_vault_settings(root);
                }
                let arg = rest.trim();
                let target_rel = match arg.to_ascii_lowercase().as_str() {
                    "prev" => app.outliner.journal_rel_path_shifted(workspace_root, -1),
                    "next" => app.outliner.journal_rel_path_shifted(workspace_root, 1),
                    "today" => {
                        crate::outliner::TuiOutlinerState::today_journal_rel_path(workspace_root)
                    }
                    _ => match crate::outliner::TuiOutlinerState::parse_journal_ymd(&format!(
                        "{arg}.md"
                    )) {
                        Some((y, m, d)) => {
                            crate::outliner::TuiOutlinerState::journal_rel_path_for_ymd(
                                workspace_root,
                                y,
                                m,
                                d,
                            )
                        }
                        None => {
                            app.push_chat_line(
                                "[outliner] usage: /journal [today|prev|next|YYYY-MM-DD]",
                            );
                            return TuiLoopAction::Continue;
                        }
                    },
                };
                if let Some(root) = workspace_root {
                    match crate::outliner::TuiOutlinerState::safe_read_vault_file(root, &target_rel)
                    {
                        Ok(Some(text)) => {
                            app.outliner.vault_root = Some(root.to_path_buf());
                            app.outliner.load_document_from_disk(&target_rel, text);
                        }
                        Ok(None) => {
                            let starter = if target_rel.ends_with(".org") {
                                "* Today\n"
                            } else {
                                "- Today\n"
                            };
                            app.outliner.vault_root = Some(root.to_path_buf());
                            app.outliner.draft_new_document(&target_rel, starter);
                        }
                        Err(err) => {
                            app.push_chat_line(&format!("[outliner] {err}"));
                            return TuiLoopAction::Continue;
                        }
                    }
                } else {
                    let starter = if target_rel.ends_with(".org") {
                        "* Today\n"
                    } else {
                        "- Today\n"
                    };
                    app.outliner.draft_new_document(&target_rel, starter);
                }
                refresh_tui_outliner_context(app, workspace_root, bridge);
                app.push_chat_line(&format!(
                    "[outliner] active={}",
                    app.outliner.active_rel_path
                ));
                return TuiLoopAction::Continue;
            }
            app.outliner.active = !app.outliner.active;
            if app.outliner.active {
                app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                if let Some(root) = workspace_root {
                    app.outliner.sync_vault_settings(root);
                }
                if let Some(root) = workspace_root
                    && crate::outliner::TuiOutlinerState::is_marked_vault(root)
                    && (app.outliner.active_rel_path.is_empty() || cmd == "/journal")
                {
                    let today_rel =
                        crate::outliner::TuiOutlinerState::today_journal_rel_path(Some(root));
                    if let Err(err) = app.outliner.open_page_by_rel_path(root, &today_rel) {
                        app.push_chat_line(&format!("[outliner] {err}"));
                        app.outliner.ensure_default_document(workspace_root);
                    }
                } else {
                    app.outliner.ensure_default_document(workspace_root);
                }
                refresh_tui_outliner_context(app, workspace_root, bridge);
                app.push_chat_line(&format!(
                    "[outliner] active={}",
                    app.outliner.active_rel_path
                ));
            } else {
                app.outliner.exit_edit_mode();
                app.push_chat_line("[outliner] closed");
            }
            return TuiLoopAction::Continue;
        }
        "/open-note" => {
            if rest.is_empty() {
                app.push_chat_line("[outliner] usage: /open-note <slug>");
            } else if let Some(root) = workspace_root {
                app.outliner.sync_vault_settings(root);
                match app.outliner.open_slug(root, rest) {
                    Ok(rel) => {
                        refresh_tui_outliner_context(app, workspace_root, bridge);
                        app.push_chat_line(&format!("[outliner] opened {rel}"));
                    }
                    Err(err) => app.push_chat_line(&format!("[outliner] {err}")),
                }
            } else {
                app.push_chat_line("[outliner] no workspace root");
            }
            return TuiLoopAction::Continue;
        }
        "/pages" => {
            if let (Some(b), Some(root)) = (bridge, workspace_root) {
                let ns = (!rest.trim().is_empty()).then(|| rest.trim().to_owned());
                match b.graph_page_list(&srx_proto::GraphPageListReq {
                    vault_root: root.display().to_string(),
                    namespace_prefix: ns,
                    cursor: None,
                    limit: 50,
                }) {
                    Ok(resp) => {
                        app.outliner.page_list = resp.pages.clone();
                        app.push_chat_line(&format!(
                            "[pages] count={} rev={}",
                            resp.pages.len(),
                            resp.graph_rev
                        ));
                        for page in resp.pages.iter().take(25) {
                            app.push_chat_line(&format!(
                                "  {} ({})",
                                crate::outliner::scrub_tui_text(&page.slug),
                                crate::outliner::scrub_tui_text(&page.rel_path)
                            ));
                        }
                    }
                    Err(err) => app.push_chat_line(&format!("[pages] {err}")),
                }
            } else {
                app.push_chat_line("[pages] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/journals" => {
            app.outliner.active = true;
            app.outliner.journals_selected_idx = 0;
            app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Journals;
            if let Some(root) = workspace_root {
                app.outliner.vault_root = Some(root.to_path_buf());
                app.outliner.sync_vault_settings(root);
            }
            return TuiLoopAction::Continue;
        }
        "/recent" => {
            let trimmed = rest.trim();
            if let Ok(idx1) = trimmed.parse::<usize>()
                && idx1 >= 1
                && let Some(rel) = app.outliner.recent_pages.get(idx1 - 1).cloned()
                && let Some(root) = workspace_root
            {
                match app.outliner.open_rel_path_or_starter(root, &rel) {
                    Ok(_) => {
                        app.outliner.active = true;
                        app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                        refresh_tui_outliner_context(app, workspace_root, bridge);
                        app.push_chat_line(&format!(
                            "[recent] opened {}",
                            crate::outliner::scrub_tui_text(&rel)
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[recent] {err}")),
                }
            } else if app.outliner.recent_pages.is_empty() {
                app.push_chat_line("[recent] none");
            } else {
                let lines: Vec<String> = app
                    .outliner
                    .recent_pages
                    .iter()
                    .enumerate()
                    .map(|(i, rel)| {
                        format!("  {}. {}", i + 1, crate::outliner::scrub_tui_text(rel))
                    })
                    .collect();
                for line in lines {
                    app.push_chat_line(&line);
                }
            }
            return TuiLoopAction::Continue;
        }
        "/backlinks" => {
            let target = if rest.trim().is_empty() {
                app.outliner.active_slug.clone()
            } else {
                rest.trim().to_ascii_lowercase()
            };
            if target.is_empty() {
                app.push_chat_line("[backlinks] usage: /backlinks <slug>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.graph_backlinks(&srx_proto::GraphBacklinksReq {
                    vault_root: root.display().to_string(),
                    target_slug: target.clone(),
                    include_unlinked: true,
                    cursor: None,
                    limit: 50,
                }) {
                    Ok(resp) => {
                        app.outliner.backlinks = resp.hits.clone();
                        app.push_chat_line(&format!(
                            "[backlinks] target={} hits={}",
                            crate::outliner::scrub_tui_text(&target),
                            resp.hits.len()
                        ));
                        for hit in resp.hits.iter().take(20) {
                            let kind = if hit.linked { "linked" } else { "unlinked" };
                            app.push_chat_line(&format!(
                                "  [{kind}] {}: {}",
                                crate::outliner::scrub_tui_text(&hit.src_slug),
                                crate::outliner::scrub_tui_text(&hit.snippet_redacted)
                            ));
                        }
                    }
                    Err(err) => app.push_chat_line(&format!("[backlinks] {err}")),
                }
            } else {
                app.push_chat_line("[backlinks] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/link-mention" => {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let resolved = if parts.is_empty() {
                app.outliner.backlinks.iter().find(|h| !h.linked).map(|h| {
                    (
                        h.src_rel_path.clone(),
                        h.ord as usize,
                        app.outliner.active_slug.clone(),
                    )
                })
            } else {
                let src = parts[0].to_owned();
                let target = parts
                    .get(1)
                    .map(|s| (*s).to_owned())
                    .unwrap_or_else(|| app.outliner.active_slug.clone());
                Some((src, 0usize, target))
            };
            let Some((src_rel, block_idx, target)) = resolved else {
                app.push_chat_line(
                    "[link-mention] no unlinked hit (usage: /link-mention [src_rel_path] [target])",
                );
                return TuiLoopAction::Continue;
            };
            if target.trim().is_empty() {
                app.push_chat_line("[link-mention] usage: /link-mention <src_rel_path> <target>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match crate::outliner::TuiOutlinerState::build_link_mention_patch(
                    root, &src_rel, block_idx, &target,
                ) {
                    Ok(req) => match b.outliner_patch_file(&req) {
                        Ok(r) if !r.conflict && r.diagnostic.is_none() => {
                            app.push_chat_line(&format!(
                                "[link-mention] linked {target} in {}",
                                crate::outliner::scrub_tui_text(&src_rel)
                            ));
                        }
                        Ok(r) => {
                            let msg = r.diagnostic.unwrap_or_else(|| "CAS conflict".to_owned());
                            app.push_chat_line(&format!(
                                "[link-mention] {}",
                                crate::outliner::scrub_tui_text(&msg)
                            ));
                        }
                        Err(err) => app.push_chat_line(&format!(
                            "[link-mention] {}",
                            crate::outliner::scrub_tui_text(&err)
                        )),
                    },
                    Err(err) => app.push_chat_line(&format!(
                        "[link-mention] {}",
                        crate::outliner::scrub_tui_text(&err)
                    )),
                }
            } else {
                app.push_chat_line("[link-mention] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/new-page" => {
            let raw_title = rest.trim();
            if raw_title.is_empty() {
                app.push_chat_line("[new-page] usage: /new-page <page-title>");
                return TuiLoopAction::Continue;
            }
            match app.outliner.create_page_rel_path(raw_title) {
                Ok(rel_path) => {
                    let exists = workspace_root.is_some_and(|root| root.join(&rel_path).is_file());
                    if exists {
                        if let Some(root) = workspace_root {
                            let _ = app.outliner.open_page_by_rel_path(root, &rel_path);
                            app.outliner.active = true;
                        }
                        app.push_chat_line(&format!(
                            "[new-page] opened {}",
                            crate::outliner::scrub_tui_text(&rel_path)
                        ));
                    } else {
                        let initial = if rel_path.ends_with(".org") {
                            format!("#+TITLE: {raw_title}\n* \n")
                        } else {
                            format!("title:: {raw_title}\n- \n")
                        };
                        app.outliner.draft_new_document(&rel_path, &initial);
                        app.outliner.active = true;
                        app.outliner.enter_edit_mode();
                        app.push_chat_line(&format!(
                            "[new-page] drafted {}",
                            crate::outliner::scrub_tui_text(&rel_path)
                        ));
                    }
                }
                Err(err) => app.push_chat_line(&format!(
                    "[new-page] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/rename-page" => {
            if !app.outliner.active {
                app.push_chat_line("[rename-page] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let new_title = rest.trim();
            if new_title.is_empty() {
                app.push_chat_line("[rename-page] usage: /rename-page <new-title>");
                return TuiLoopAction::Continue;
            }
            if let Some(b) = bridge {
                match app.outliner.build_rename_page_req(new_title) {
                    Ok(req) => match b.outliner_rename_page(&req) {
                        Ok(resp) if !resp.conflict && resp.diagnostic.is_none() => {
                            if let Some(root) = workspace_root {
                                let _ =
                                    app.outliner.open_page_by_rel_path(root, &resp.new_rel_path);
                                app.outliner.sync_vault_settings(root);
                            }
                            app.push_chat_line(&format!(
                                "[rename-page] renamed to {} (updated {} backlink file(s))",
                                crate::outliner::scrub_tui_text(&resp.new_rel_path),
                                resp.updated_files
                            ));
                        }
                        Ok(resp) => app.push_chat_line(&format!(
                            "[rename-page] {}",
                            crate::outliner::scrub_tui_text(
                                resp.diagnostic.as_deref().unwrap_or("conflict")
                            )
                        )),
                        Err(err) => app.push_chat_line(&format!(
                            "[rename-page] {}",
                            crate::outliner::scrub_tui_text(&err)
                        )),
                    },
                    Err(err) => app.push_chat_line(&format!(
                        "[rename-page] {}",
                        crate::outliner::scrub_tui_text(&err)
                    )),
                }
            } else {
                app.push_chat_line("[rename-page] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/delete-page" => {
            if !app.outliner.active {
                app.push_chat_line("[delete-page] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let confirm = rest.trim();
            if confirm.is_empty() {
                app.push_chat_line("[delete-page] usage: /delete-page <confirm-title>");
                return TuiLoopAction::Continue;
            }
            if let Some(b) = bridge {
                match app.outliner.build_delete_page_req(confirm) {
                    Ok(req) => match b.outliner_delete_page(&req) {
                        Ok(resp) if resp.deleted => {
                            app.outliner.active_rel_path.clear();
                            app.outliner.source_text.clear();
                            app.outliner.block_tree =
                                srx_editor::outliner::parse_outliner("", false, "");
                            app.outliner.dirty = false;
                            app.push_chat_line(&format!(
                                "[delete-page] deleted {} ({} broken backlink file(s))",
                                crate::outliner::scrub_tui_text(&resp.rel_path),
                                resp.broken_backlink_count
                            ));
                        }
                        Ok(resp) => app.push_chat_line(&format!(
                            "[delete-page] {}",
                            crate::outliner::scrub_tui_text(
                                resp.diagnostic.as_deref().unwrap_or("delete rejected")
                            )
                        )),
                        Err(err) => app.push_chat_line(&format!(
                            "[delete-page] {}",
                            crate::outliner::scrub_tui_text(&err)
                        )),
                    },
                    Err(err) => app.push_chat_line(&format!(
                        "[delete-page] {}",
                        crate::outliner::scrub_tui_text(&err)
                    )),
                }
            } else {
                app.push_chat_line("[delete-page] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/block-ref" => {
            if !app.outliner.active {
                app.push_chat_line("[block-ref] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            match app.outliner.ensure_focused_block_uuid() {
                Ok(ref_str) => app.push_chat_line(&format!(
                    "[block-ref] {}",
                    crate::outliner::scrub_tui_text(&ref_str)
                )),
                Err(err) => app.push_chat_line(&format!(
                    "[block-ref] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/clock" => {
            if !app.outliner.active {
                app.push_chat_line("[clock] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                .unwrap_or(0);
            match app.outliner.toggle_focused_block_clock(now_secs) {
                Ok(true) => app.push_chat_line("[clock] started"),
                Ok(false) => app.push_chat_line("[clock] stopped"),
                Err(err) => app.push_chat_line(&format!(
                    "[clock] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/schedule" | "/deadline" if cmd == "/deadline" || is_outliner_planning_arg(rest) => {
            if !app.outliner.active {
                app.push_chat_line("[plan] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let kind = if cmd == "/deadline" {
                srx_editor::outliner::PlanningKind::Deadline
            } else {
                srx_editor::outliner::PlanningKind::Scheduled
            };
            let mut parts = rest.split_whitespace();
            let Some(date_arg) = parts.next() else {
                app.push_chat_line(&format!(
                    "[{}] usage: {cmd} <YYYY-MM-DD|clear> [repeater]",
                    &cmd[1..]
                ));
                return TuiLoopAction::Continue;
            };
            let (date_opt, rep_opt) = if date_arg.eq_ignore_ascii_case("clear") {
                (None, None)
            } else {
                (Some(date_arg), parts.next())
            };
            match app
                .outliner
                .set_focused_block_planning(kind, date_opt, rep_opt)
            {
                Ok(()) => app.push_chat_line(&format!(
                    "[{}] {}",
                    &cmd[1..],
                    if date_opt.is_some() {
                        "updated"
                    } else {
                        "cleared"
                    }
                )),
                Err(err) => app.push_chat_line(&format!(
                    "[{}] {}",
                    &cmd[1..],
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/prop" => {
            if !app.outliner.active {
                app.push_chat_line("[prop] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let mut parts = rest.splitn(2, char::is_whitespace);
            let Some(key) = parts.next().filter(|k| !k.is_empty()) else {
                app.push_chat_line("[prop] usage: /prop <key> <value|clear>");
                return TuiLoopAction::Continue;
            };
            let raw_val = parts.next().unwrap_or("").trim();
            if raw_val.is_empty() {
                app.push_chat_line("[prop] usage: /prop <key> <value|clear>");
                return TuiLoopAction::Continue;
            }
            let val_opt = (!raw_val.eq_ignore_ascii_case("clear")).then_some(raw_val);
            match app.outliner.set_focused_block_property(key, val_opt) {
                Ok(()) => app.push_chat_line(&format!(
                    "[prop] {}",
                    if val_opt.is_some() {
                        "saved"
                    } else {
                        "deleted"
                    }
                )),
                Err(err) => {
                    app.push_chat_line(&format!("[prop] {}", crate::outliner::scrub_tui_text(&err)))
                }
            }
            return TuiLoopAction::Continue;
        }
        "/page-prop" => {
            if !app.outliner.active {
                app.push_chat_line("[page-prop] open a note with /outliner first");
                return TuiLoopAction::Continue;
            }
            let mut parts = rest.splitn(2, char::is_whitespace);
            let Some(key) = parts.next().filter(|k| !k.is_empty()) else {
                app.push_chat_line("[page-prop] usage: /page-prop <key> <value|clear>");
                return TuiLoopAction::Continue;
            };
            let raw_val = parts.next().unwrap_or("").trim();
            if raw_val.is_empty() {
                app.push_chat_line("[page-prop] usage: /page-prop <key> <value|clear>");
                return TuiLoopAction::Continue;
            }
            let val_opt = (!raw_val.eq_ignore_ascii_case("clear")).then_some(raw_val);
            match app.outliner.set_page_property(key, val_opt) {
                Ok(()) => app.push_chat_line(&format!(
                    "[page-prop] {}",
                    if val_opt.is_some() {
                        "saved"
                    } else {
                        "deleted"
                    }
                )),
                Err(err) => app.push_chat_line(&format!(
                    "[page-prop] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/template" => {
            if rest.trim().is_empty() {
                if let Some(root) = workspace_root {
                    let names = crate::outliner::TuiOutlinerState::list_vault_templates(root);
                    if names.is_empty() {
                        app.push_chat_line("[template] none found (usage: /template <name>)");
                    } else {
                        let safe: Vec<String> = names
                            .iter()
                            .map(|n| crate::outliner::scrub_tui_text(n))
                            .collect();
                        app.push_chat_line(&format!(
                            "[template] available: {} (use /template <name>)",
                            safe.join(", ")
                        ));
                    }
                } else {
                    app.push_chat_line("[template] usage: /template <name>");
                }
            } else if let Some(root) = workspace_root {
                let tpl_name = rest.trim();
                match app.outliner.apply_template_from_vault(root, tpl_name) {
                    Ok(lines) => {
                        if let Some(b) = bridge {
                            let _ = app.outliner.save_to_daemon(b, root);
                        }
                        app.push_chat_line(&format!(
                            "[template] inserted '{}' ({lines} lines)",
                            crate::outliner::scrub_tui_text(tpl_name)
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[template] {err}")),
                }
            } else {
                app.push_chat_line("[template] no workspace root");
            }
            return TuiLoopAction::Continue;
        }
        "/delete-block" => {
            if !app.outliner.active {
                app.push_chat_line("[outliner] open a note first");
            } else if app.outliner.delete_focused_subtree() {
                if let (Some(b), Some(root)) = (bridge, workspace_root) {
                    let _ = app.outliner.save_to_daemon(b, root);
                }
                app.push_chat_line("[outliner] deleted focused subtree");
            } else {
                app.push_chat_line("[outliner] nothing to delete");
            }
            return TuiLoopAction::Continue;
        }
        "/home" => {
            if let Some(root) = workspace_root {
                app.outliner.sync_vault_settings(root);
                app.outliner.active = true;
                app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                let res = if let Some(home) = app.outliner.default_home.clone() {
                    app.outliner.open_slug(root, &home)
                } else {
                    let today =
                        crate::outliner::TuiOutlinerState::today_journal_rel_path(Some(root));
                    app.outliner
                        .open_page_by_rel_path(root, &today)
                        .map(|()| today)
                };
                match res {
                    Ok(rel) => {
                        refresh_tui_outliner_context(app, workspace_root, bridge);
                        app.push_chat_line(&format!(
                            "[home] opened {}",
                            crate::outliner::scrub_tui_text(&rel)
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[home] {err}")),
                }
            } else {
                app.push_chat_line("[home] no workspace root");
            }
            return TuiLoopAction::Continue;
        }
        "/favorites" => {
            if let Some(root) = workspace_root {
                app.outliner.sync_vault_settings(root);
                let target = rest.trim();
                if target.is_empty() {
                    if app.outliner.favorites.is_empty() {
                        app.push_chat_line("[favorites] none configured");
                    } else {
                        let safe: Vec<String> = app
                            .outliner
                            .favorites
                            .iter()
                            .map(|f| crate::outliner::scrub_tui_text(f))
                            .collect();
                        app.push_chat_line(&format!("[favorites] {}", safe.join(", ")));
                    }
                } else {
                    app.outliner.active = true;
                    app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Outliner;
                    match app.outliner.open_slug(root, target) {
                        Ok(rel) => {
                            refresh_tui_outliner_context(app, workspace_root, bridge);
                            app.push_chat_line(&format!(
                                "[favorites] opened {}",
                                crate::outliner::scrub_tui_text(&rel)
                            ));
                        }
                        Err(err) => app.push_chat_line(&format!("[favorites] {err}")),
                    }
                }
            } else {
                app.push_chat_line("[favorites] no workspace root");
            }
            return TuiLoopAction::Continue;
        }
        "/outliner-settings" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[outliner-settings] no workspace root");
                return TuiLoopAction::Continue;
            };
            let trimmed = rest.trim();
            if trimmed.is_empty() {
                app.outliner.sync_vault_settings(root);
                let s = crate::outliner::read_configured_vault_settings(Some(root));
                let wf = if s.preferred_workflow_later {
                    "now"
                } else {
                    "todo"
                };
                let home = s.default_home.as_deref().unwrap_or("none");
                app.push_chat_line(&format!(
                    "[outliner-settings] format={} workflow={} home={} pages={} journals={} favorites={}",
                    crate::outliner::scrub_tui_text(&s.preferred_format),
                    wf,
                    crate::outliner::scrub_tui_text(home),
                    crate::outliner::scrub_tui_text(&s.pages_dir),
                    crate::outliner::scrub_tui_text(&s.journals_dir),
                    s.favorites.len()
                ));
                return TuiLoopAction::Continue;
            }
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let key = parts.next().unwrap_or("").to_ascii_lowercase();
            let val = parts.next().unwrap_or("").trim();
            if val.is_empty() {
                app.push_chat_line(
                    "[outliner-settings] usage: /outliner-settings [format|workflow|home|pages|journals] <value>",
                );
                return TuiLoopAction::Continue;
            }
            let mut patch = crate::outliner::TuiVaultSettingsPatch::default();
            match key.as_str() {
                "format" => patch.preferred_format = Some(val.to_owned()),
                "workflow" => patch.preferred_workflow = Some(val.to_owned()),
                "home" => {
                    patch.default_home =
                        Some((!val.eq_ignore_ascii_case("clear")).then(|| val.to_owned()));
                }
                "pages" => patch.pages_dir = Some(val.to_owned()),
                "journals" => patch.journals_dir = Some(val.to_owned()),
                _ => {
                    app.push_chat_line(
                        "[outliner-settings] unknown key (use format|workflow|home|pages|journals)",
                    );
                    return TuiLoopAction::Continue;
                }
            }
            match app.outliner.update_vault_settings(root, &patch) {
                Ok(s) => {
                    let wf = if s.preferred_workflow_later {
                        "now"
                    } else {
                        "todo"
                    };
                    let home = s.default_home.as_deref().unwrap_or("none");
                    app.push_chat_line(&format!(
                        "[outliner-settings] saved format={} workflow={} home={} pages={} journals={}",
                        crate::outliner::scrub_tui_text(&s.preferred_format),
                        wf,
                        crate::outliner::scrub_tui_text(home),
                        crate::outliner::scrub_tui_text(&s.pages_dir),
                        crate::outliner::scrub_tui_text(&s.journals_dir)
                    ));
                }
                Err(err) => app.push_chat_line(&format!(
                    "[outliner-settings] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/macro" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[macro] no workspace root");
                return TuiLoopAction::Continue;
            };
            let trimmed = rest.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("list") {
                app.outliner.sync_vault_settings(root);
                let entries: Vec<String> = app
                    .outliner
                    .macros
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "{}={}",
                            crate::outliner::scrub_tui_text(k),
                            crate::outliner::scrub_tui_text(v)
                        )
                    })
                    .collect();
                let summary = if entries.is_empty() {
                    "(none)".to_owned()
                } else {
                    entries.join(", ")
                };
                app.push_chat_line(&format!(
                    "[macro] count={} {summary}",
                    app.outliner.macros.len()
                ));
                return TuiLoopAction::Continue;
            }
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("").trim();
            let value = parts.next().unwrap_or("").trim();
            if name.is_empty() || value.is_empty() {
                app.push_chat_line("[macro] usage: /macro [list|<name> <template|clear>]");
                return TuiLoopAction::Continue;
            }
            let tpl_opt = if value.eq_ignore_ascii_case("clear") {
                None
            } else {
                Some(value)
            };
            match app.outliner.upsert_vault_macro(root, name, tpl_opt) {
                Ok(s) => {
                    let action = if tpl_opt.is_some() {
                        "saved"
                    } else {
                        "cleared"
                    };
                    app.push_chat_line(&format!(
                        "[macro] {action} {} (total={})",
                        crate::outliner::scrub_tui_text(&name.to_ascii_lowercase()),
                        s.macros.len()
                    ));
                }
                Err(err) => app.push_chat_line(&format!(
                    "[macro] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/assets" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[assets] no workspace root");
                return TuiLoopAction::Continue;
            };
            let assets = crate::outliner::list_vault_assets(root);
            if assets.is_empty() {
                app.push_chat_line("[assets] count=0 (none)");
            } else {
                let parts: Vec<String> = assets
                    .iter()
                    .map(|(n, sz)| format!("{} ({sz} B)", crate::outliner::scrub_tui_text(n)))
                    .collect();
                app.push_chat_line(&format!(
                    "[assets] count={} {}",
                    assets.len(),
                    parts.join(", ")
                ));
            }
            return TuiLoopAction::Continue;
        }
        "/zoom" => {
            let arg = rest.trim();
            if arg.is_empty() {
                let zoomed = app.outliner.toggle_zoom_current();
                if zoomed {
                    let crumbs: Vec<String> = app
                        .outliner
                        .zoomed_breadcrumb_indices()
                        .into_iter()
                        .map(|i| format!("#{i}"))
                        .collect();
                    app.push_chat_line(&format!("[zoom] {}", crumbs.join(" > ")));
                } else {
                    app.push_chat_line("[zoom] cleared");
                }
            } else if arg.eq_ignore_ascii_case("clear") {
                app.outliner.unzoom();
                app.push_chat_line("[zoom] cleared");
            } else if let Ok(idx) = arg.parse::<usize>() {
                match app.outliner.zoom_to_block(Some(idx)) {
                    Ok(()) => {
                        let crumbs: Vec<String> = app
                            .outliner
                            .zoomed_breadcrumb_indices()
                            .into_iter()
                            .map(|i| format!("#{i}"))
                            .collect();
                        app.push_chat_line(&format!("[zoom] {}", crumbs.join(" > ")));
                    }
                    Err(err) => app.push_chat_line(&format!(
                        "[zoom] {}",
                        crate::outliner::scrub_tui_text(&err)
                    )),
                }
            } else {
                app.push_chat_line("[zoom] usage: /zoom [clear|<block_idx>]");
            }
            return TuiLoopAction::Continue;
        }
        "/add-block" => {
            let trimmed = rest.trim();
            if trimmed.is_empty() {
                app.push_chat_line("[add-block] usage: /add-block [child|sibling] <text>");
                return TuiLoopAction::Continue;
            }
            let (as_child, body) = if let Some(after) = trimmed.strip_prefix("child ") {
                (true, after)
            } else if let Some(after) = trimmed.strip_prefix("sibling ") {
                (false, after)
            } else {
                (true, trimmed)
            };
            match app.outliner.insert_block_with_text(as_child, body) {
                Ok(idx) => app.push_chat_line(&format!("[add-block] inserted block #{idx}")),
                Err(err) => app.push_chat_line(&format!(
                    "[add-block] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/export-note" => {
            let arg = rest.trim().to_ascii_lowercase();
            let fmt = match arg.as_str() {
                "" | "md" | "markdown" => srx_editor::outliner::CleanExportFormat::Markdown,
                "txt" | "text" => srx_editor::outliner::CleanExportFormat::PlainText,
                _ => {
                    app.push_chat_line("[export-note] usage: /export-note [md|txt]");
                    return TuiLoopAction::Continue;
                }
            };
            match app.outliner.export_active_clean(fmt) {
                Ok(exported) => {
                    let lines: Vec<&str> = exported.lines().collect();
                    for line in lines.iter().take(32) {
                        app.push_chat_line(&format!(
                            "[export-note] {}",
                            crate::outliner::scrub_tui_text(line)
                        ));
                    }
                    if lines.len() > 32 {
                        app.push_chat_line(&format!(
                            "[export-note] ... ({} more lines omitted)",
                            lines.len() - 32
                        ));
                    }
                }
                Err(err) => app.push_chat_line(&format!(
                    "[export-note] {}",
                    crate::outliner::scrub_tui_text(&err)
                )),
            }
            return TuiLoopAction::Continue;
        }
        "/transclude" => {
            app.outliner.refresh_transclusions();
            if app.outliner.resolved_transclusions.is_empty() {
                app.push_chat_line("[transclude] no transclusions in active note");
            } else {
                let total = app.outliner.resolved_transclusions.len();
                let lines: Vec<String> = app
                    .outliner
                    .resolved_transclusions
                    .iter()
                    .take(32)
                    .map(|(key, target)| {
                        format!(
                            "[transclude] {} -> {}: {}",
                            crate::outliner::scrub_tui_text(key),
                            crate::outliner::scrub_tui_text(&target.rel_path),
                            crate::outliner::scrub_tui_text(&target.text.replace('\n', " | "))
                        )
                    })
                    .collect();
                for line in lines {
                    app.push_chat_line(&line);
                }
                if total > 32 {
                    app.push_chat_line(&format!("[transclude] ... ({} more omitted)", total - 32));
                }
            }
            return TuiLoopAction::Continue;
        }
        "/query-table" => {
            let arg = rest.trim();
            let lower = arg.to_ascii_lowercase();
            if lower.is_empty() || lower == "toggle" {
                let on = app.outliner.toggle_query_table_mode();
                app.push_chat_line(&format!(
                    "[query-table] mode={}",
                    if on { "table" } else { "list" }
                ));
            } else if lower == "on" {
                app.outliner.query_table_mode = true;
                app.push_chat_line("[query-table] mode=table");
            } else if lower == "off" {
                app.outliner.query_table_mode = false;
                app.push_chat_line("[query-table] mode=list");
            } else if let Some(spec) = arg.strip_prefix("sort ") {
                let mut parts = spec.split_whitespace();
                let col_tok = parts.next().unwrap_or("");
                let dir_tok = parts.next().unwrap_or("asc").to_ascii_lowercase();
                match srx_editor::outliner::QueryTableColumn::from_token(col_tok) {
                    Some(col) => {
                        let desc = matches!(dir_tok.as_str(), "desc" | "down" | "true");
                        app.outliner.set_query_table_sort(Some(col), desc);
                        app.outliner.query_table_mode = true;
                        app.push_chat_line(&format!(
                            "[query-table] sort={} {}",
                            col.as_key(),
                            if desc { "desc" } else { "asc" }
                        ));
                    }
                    None => app.push_chat_line(
                        "[query-table] unknown column (use page|task|priority|due|block|path|ord)",
                    ),
                }
            } else if let Some(cols_raw) = arg.strip_prefix("cols ") {
                let cols = srx_editor::outliner::parse_query_columns_spec(cols_raw);
                let names: Vec<&str> = cols.iter().map(|c| c.as_key()).collect();
                app.outliner.set_query_table_columns(cols);
                app.outliner.query_table_mode = true;
                app.push_chat_line(&format!("[query-table] cols={}", names.join(",")));
            } else {
                app.push_chat_line(
                    "[query-table] usage: /query-table [toggle|on|off|sort <col> [asc|desc]|cols <c1,c2>]",
                );
            }
            if app.outliner.query_table_mode && !app.outliner.last_query_rows.is_empty() {
                let table = app.outliner.format_last_query_table();
                let lines: Vec<String> = table
                    .lines()
                    .take(16)
                    .map(|l| format!("[query-table] {l}"))
                    .collect();
                for line in lines {
                    app.push_chat_line(&line);
                }
            }
            return TuiLoopAction::Continue;
        }
        "/aliases" => {
            let arg = rest.trim();
            if arg.is_empty() {
                let aliases = app.outliner.active_page_aliases();
                if aliases.is_empty() {
                    app.push_chat_line("[aliases] none");
                } else {
                    app.push_chat_line(&format!(
                        "[aliases] {}",
                        crate::outliner::scrub_tui_text(&aliases.join(", "))
                    ));
                }
            } else if let Some(target) = arg.strip_prefix("resolve ") {
                let Some(root) = workspace_root else {
                    app.push_chat_line("[aliases] no workspace root");
                    return TuiLoopAction::Continue;
                };
                match app.outliner.open_slug(root, target.trim()) {
                    Ok(rel) => app.push_chat_line(&format!(
                        "[aliases] opened {}",
                        crate::outliner::scrub_tui_text(&rel)
                    )),
                    Err(err) => app.push_chat_line(&format!(
                        "[aliases] {}",
                        crate::outliner::scrub_tui_text(&err)
                    )),
                }
            } else if arg.eq_ignore_ascii_case("unlinked") {
                let hits = app.outliner.find_unlinked_alias_mentions();
                if hits.is_empty() {
                    app.push_chat_line("[aliases] no unlinked alias mentions");
                } else {
                    let lines: Vec<String> = hits
                        .iter()
                        .take(32)
                        .map(|h| {
                            format!(
                                "[aliases] {}#{} ({}): {}",
                                crate::outliner::scrub_tui_text(&h.src_rel_path),
                                h.block_idx,
                                crate::outliner::scrub_tui_text(&h.alias),
                                crate::outliner::scrub_tui_text(&h.snippet)
                            )
                        })
                        .collect();
                    for line in lines {
                        app.push_chat_line(&line);
                    }
                }
            } else {
                app.push_chat_line("[aliases] usage: /aliases [resolve <name>|unlinked]");
            }
            return TuiLoopAction::Continue;
        }
        "/ns" => {
            let arg = rest.trim();
            if arg.eq_ignore_ascii_case("up") {
                let Some(root) = workspace_root else {
                    app.push_chat_line("[ns] no workspace root");
                    return TuiLoopAction::Continue;
                };
                match app.outliner.open_namespace_parent(root) {
                    Ok(Some(rel)) => app.push_chat_line(&format!(
                        "[ns] opened {}",
                        crate::outliner::scrub_tui_text(&rel)
                    )),
                    Ok(None) => app.push_chat_line("[ns] no parent namespace"),
                    Err(err) => app
                        .push_chat_line(&format!("[ns] {}", crate::outliner::scrub_tui_text(&err))),
                }
            } else if arg.eq_ignore_ascii_case("tree") || arg.starts_with("tree ") {
                let prefix = arg.strip_prefix("tree").map(str::trim).unwrap_or("");
                let h = app.outliner.namespace_hierarchy(Some(prefix));
                if h.children.is_empty() {
                    app.push_chat_line("[ns] no namespace pages found");
                } else {
                    let rendered = srx_editor::outliner::format_namespace_tree(&h);
                    let lines: Vec<String> = rendered
                        .lines()
                        .take(64)
                        .map(|line| format!("[ns] {}", crate::outliner::scrub_tui_text(line)))
                        .collect();
                    for line in lines {
                        app.push_chat_line(&line);
                    }
                }
            } else if arg.is_empty() {
                let crumbs = app.outliner.active_namespace_breadcrumbs();
                let mut lines: Vec<String> = Vec::new();
                if crumbs.len() > 1 {
                    let trail = crumbs
                        .iter()
                        .map(|c| c.label.as_str())
                        .collect::<Vec<_>>()
                        .join(" / ");
                    lines.push(format!("[ns] {}", crate::outliner::scrub_tui_text(&trail)));
                }
                let h = app.outliner.namespace_hierarchy(None);
                if h.children.is_empty() {
                    lines.push("[ns] no namespace children".to_owned());
                } else {
                    let rendered = srx_editor::outliner::format_namespace_tree(&h);
                    for line in rendered.lines().take(64) {
                        lines.push(format!("[ns] {}", crate::outliner::scrub_tui_text(line)));
                    }
                }
                for line in lines {
                    app.push_chat_line(&line);
                }
            } else {
                let h = app.outliner.namespace_hierarchy(Some(arg));
                if h.children.is_empty() {
                    app.push_chat_line("[ns] no namespace children");
                } else {
                    let rendered = srx_editor::outliner::format_namespace_tree(&h);
                    let lines: Vec<String> = rendered
                        .lines()
                        .take(64)
                        .map(|line| format!("[ns] {}", crate::outliner::scrub_tui_text(line)))
                        .collect();
                    for line in lines {
                        app.push_chat_line(&line);
                    }
                }
            }
            return TuiLoopAction::Continue;
        }
        "/favorite" => {
            if let Some(root) = workspace_root {
                match app.outliner.toggle_favorite_active_page(root) {
                    Ok(added) => {
                        let verb = if added { "added" } else { "removed" };
                        app.push_chat_line(&format!(
                            "[favorite] {verb} {}",
                            crate::outliner::scrub_tui_text(&app.outliner.active_slug)
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[favorite] {err}")),
                }
            } else {
                app.push_chat_line("[favorite] no workspace root");
            }
            return TuiLoopAction::Continue;
        }
        "/query" => {
            if rest.is_empty() {
                app.push_chat_line("[query] usage: /query <expr>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.graph_query(&srx_proto::GraphQueryReq {
                    vault_root: root.display().to_string(),
                    query_expr: rest.to_owned(),
                    cursor: None,
                    limit: 25,
                }) {
                    Ok(resp) => {
                        app.outliner.last_query_title = Some(rest.to_owned());
                        app.outliner.last_query_rows = resp.rows.clone();
                        app.push_chat_line(&format!(
                            "[query] rows={} rev={}",
                            resp.rows.len(),
                            resp.graph_rev
                        ));
                        for row in resp.rows.iter().take(15) {
                            app.push_chat_line(&format!(
                                "  [{}#{}] {}",
                                crate::outliner::scrub_tui_text(&row.slug),
                                row.ord,
                                crate::outliner::scrub_tui_text(&row.body_redacted)
                            ));
                        }
                    }
                    Err(err) => app.push_chat_line(&format!("[query] {err}")),
                }
            } else {
                app.push_chat_line("[query] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/srs" => {
            app.outliner.active = true;
            app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Srs;
            if let (Some(b), Some(root)) = (bridge, workspace_root) {
                let now_epoch_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                match b.srs_due_list(&srx_proto::SrsDueListReq {
                    vault_root: root.display().to_string(),
                    now_epoch_s,
                    limit: 50,
                    cursor: None,
                }) {
                    Ok(resp) => app.outliner.apply_srs_due_resp(resp),
                    Err(err) => app.push_chat_line(&format!("[srs] {err}")),
                }
            }
            app.push_chat_line(&format!(
                "[srs] due_total={} shown={}",
                app.outliner.srs_due_total,
                app.outliner.srs_cards.len()
            ));
            return TuiLoopAction::Continue;
        }
        "/graph" => {
            app.outliner.active = true;
            app.outliner.view_mode = crate::outliner::TuiOutlinerViewMode::Graph;
            if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.graph_force_layout(&srx_proto::GraphForceLayoutReq {
                    vault_root: root.display().to_string(),
                    max_nodes: 128,
                    max_edges: 256,
                    iterations: 40,
                }) {
                    Ok(resp) => app.outliner.apply_graph_layout_resp(resp),
                    Err(err) => app.push_chat_line(&format!("[graph] {err}")),
                }
            }
            let (nodes, edges) = app
                .outliner
                .graph_layout
                .as_ref()
                .map_or((0, 0), |l| (l.nodes.len(), l.edges.len()));
            app.push_chat_line(&format!("[graph] nodes={nodes} edges={edges}"));
            return TuiLoopAction::Continue;
        }
        "/datalog" => {
            if rest.is_empty() {
                app.push_chat_line("[datalog] usage: /datalog <query-expr>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.graph_datalog_query(&srx_proto::GraphDatalogQueryReq {
                    vault_root: root.display().to_string(),
                    query_expr: rest.to_owned(),
                    preset: Some(srx_proto::DatalogResultPreset::Compact),
                    limit: 25,
                    cursor: None,
                }) {
                    Ok(resp) => {
                        app.outliner.last_query_title = Some(rest.to_owned());
                        app.outliner.last_query_rows = resp.rows.clone();
                        app.push_chat_line(&format!(
                            "[datalog] rows={} total={} rev={} strata={} joins={} depth={}",
                            resp.rows.len(),
                            resp.total_count,
                            resp.graph_rev,
                            resp.strata_used,
                            resp.joins_used,
                            resp.recursive_depth
                        ));
                        for row in resp.rows.iter().take(15) {
                            app.push_chat_line(&format!(
                                "  [{}#{}] {}",
                                crate::outliner::scrub_tui_text(&row.slug),
                                row.ord,
                                crate::outliner::scrub_tui_text(&row.body_redacted)
                            ));
                        }
                    }
                    Err(err) => app.push_chat_line(&format!("[datalog] {err}")),
                }
            } else {
                app.push_chat_line("[datalog] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/whiteboard" => {
            if rest.is_empty() {
                app.push_chat_line("[whiteboard] usage: /whiteboard <slug>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.whiteboard_load(&srx_proto::WhiteboardLoadReq {
                    vault_root: root.display().to_string(),
                    slug: rest.to_owned(),
                }) {
                    Ok(resp) => {
                        let summary = if resp.exists {
                            srx_kit::parse_whiteboard_yaml(&resp.yaml_body)
                                .map(|d| format!("shapes={}", d.shapes.len()))
                                .unwrap_or_else(|e| format!("parse_err={e}"))
                        } else {
                            "missing".to_owned()
                        };
                        app.push_chat_line(&format!(
                            "[whiteboard] {} exists={} {}",
                            resp.rel_path, resp.exists, summary
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[whiteboard] {err}")),
                }
            } else {
                app.push_chat_line("[whiteboard] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/pdf-notes" => {
            if rest.is_empty() {
                app.push_chat_line("[pdf-notes] usage: /pdf-notes <stem>");
            } else if let (Some(b), Some(root)) = (bridge, workspace_root) {
                match b.pdf_annotation_list(&srx_proto::PdfAnnotationListReq {
                    vault_root: root.display().to_string(),
                    pdf_stem: rest.to_owned(),
                }) {
                    Ok(resp) => {
                        let summary = if resp.exists {
                            srx_kit::parse_pdf_annot_yaml(&resp.yaml_body)
                                .map(|s| format!("annotations={}", s.annotations.len()))
                                .unwrap_or_else(|e| format!("parse_err={e}"))
                        } else {
                            "missing".to_owned()
                        };
                        app.push_chat_line(&format!(
                            "[pdf-notes] {} exists={} {}",
                            resp.rel_path, resp.exists, summary
                        ));
                    }
                    Err(err) => app.push_chat_line(&format!("[pdf-notes] {err}")),
                }
            } else {
                app.push_chat_line("[pdf-notes] daemon offline");
            }
            return TuiLoopAction::Continue;
        }
        "/import-sublime" => {
            if rest.is_empty() {
                app.push_chat_line("[sublime] usage: /import-sublime <jsonc-keymap>");
            } else {
                match app.editor.import_sublime_keymap(rest) {
                    Ok(rep) => app.push_chat_line(&format!(
                        "[sublime] imported={} skipped={} blocked={}",
                        rep.imported_count,
                        rep.skipped_commands.len(),
                        rep.blocked_safety_chords.len()
                    )),
                    Err(e) => app.push_chat_line(&format!("[sublime] {e}")),
                }
            }
            return TuiLoopAction::Continue;
        }
        "/agents" => {
            app.overlay = crate::app::TuiOverlay::Agents;
            #[cfg(unix)]
            if let Some(b) = bridge {
                if let Some(spawn_rest) = rest.strip_prefix("spawn ") {
                    let mut parts = spawn_rest.splitn(3, ' ');
                    let (Some(ty), Some(role), Some(prompt)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        app.push_chat_line("[agents] usage: /agents spawn <type> <role> <prompt>");
                        return TuiLoopAction::Continue;
                    };
                    match b.subagent_spawn(&srx_proto::SubagentSpawnReq {
                        type_name: ty.to_owned(),
                        role: role.to_owned(),
                        prompt: prompt.to_owned(),
                        workspace_mode: None,
                    }) {
                        Ok(sa) => {
                            app.push_chat_line(&format!(
                                "[agents] spawned {} ({})",
                                sa.conversation_id, sa.role
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                } else if let Some(msg_rest) = rest.strip_prefix("message ") {
                    let mut parts = msg_rest.splitn(2, ' ');
                    let (Some(cid), Some(msg)) = (parts.next(), parts.next()) else {
                        app.push_chat_line("[agents] usage: /agents message <id> <text>");
                        return TuiLoopAction::Continue;
                    };
                    match b.subagent_message(&srx_proto::SubagentMessageReq {
                        conversation_id: cid.trim().to_owned(),
                        message: msg.trim().to_owned(),
                    }) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[agents] delivered to {} (inbox={})",
                            r.conversation_id, r.inbox_len
                        )),
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                } else if let Some(target) = rest.strip_prefix("kill ") {
                    let kill_all = target.trim() == "all";
                    match b.subagent_kill(&srx_proto::SubagentKillReq {
                        conversation_id: if kill_all {
                            None
                        } else {
                            Some(target.trim().to_owned())
                        },
                        kill_all,
                    }) {
                        Ok(r) => app.push_chat_line(&format!("[agents] killed {}", r.killed_count)),
                        Err(e) => app.push_chat_line(&format!("[agents] {e}")),
                    }
                }
                if let Ok(rows) = b.subagent_list() {
                    app.subagents = rows;
                }
            }
            return TuiLoopAction::Continue;
        }
        "/models" => {
            app.push_chat_line("[models] 42 offline providers ready (`srx models` for full list).");
            return TuiLoopAction::Continue;
        }
        "/settings" if rest.trim().is_empty() => {
            let modal = crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::SettingsPicker,
                &[],
            );
            app.push_chat_line(&format!(
                "[settings] {} categories (compaction=20%, secrets=os-keyring):",
                modal.items.len()
            ));
            for item in modal.items {
                app.push_chat_line(&format!("  {} — {}", item.label, item.detail));
            }
            return TuiLoopAction::Continue;
        }
        "/keybinds" => {
            app.push_chat_line(
                "[keybinds] Ctrl+K leader | Ctrl+P palette | Tab pane | Alt+A approval",
            );
            for (cmd_name, desc) in crate::opencode::TUI_SLASH_HELP_ROWS {
                app.push_chat_line(&format!("  {cmd_name} — {desc}"));
            }
            return TuiLoopAction::Continue;
        }
        "/delivery" => {
            let mode = rest.trim().to_ascii_lowercase();
            let chosen = if mode == "queue" { "queue" } else { "steer" };
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                    default_prompt_delivery: Some(chosen.to_owned()),
                    ..srx_proto::AntigravitySettingsUpdateReq::default()
                }) {
                    Ok(s) => app.push_chat_line(&format!(
                        "[delivery] Inbox delivery mode persisted as {}.",
                        s.default_prompt_delivery
                    )),
                    Err(e) => app.push_chat_line(&format!("[delivery] {e}")),
                }
                return TuiLoopAction::Continue;
            }
            app.push_chat_line(&format!("[delivery] Inbox delivery mode set to {chosen}."));
            return TuiLoopAction::Continue;
        }
        "/effort" => {
            let lvl = rest.trim().to_ascii_lowercase();
            let (chosen, wire_lvl) = match lvl.as_str() {
                "low" => ("low", "low"),
                "high" => ("high", "high"),
                "max" | "xhigh" => ("max", "xhigh"),
                _ => ("medium", "medium"),
            };
            #[cfg(not(unix))]
            let _ = wire_lvl;
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                    thinking_level: Some(wire_lvl.to_owned()),
                    ..srx_proto::AntigravitySettingsUpdateReq::default()
                }) {
                    Ok(s) => app.push_chat_line(&format!(
                        "[effort] Reasoning effort persisted as {chosen} (thinking={}).",
                        s.thinking_level
                    )),
                    Err(e) => app.push_chat_line(&format!("[effort] {e}")),
                }
                return TuiLoopAction::Continue;
            }
            app.push_chat_line(&format!("[effort] Reasoning effort set to {chosen}."));
            return TuiLoopAction::Continue;
        }
        "/stage-revert" | "/clear-revert" | "/commit-revert" => {
            let Some(b) = bridge else {
                app.push_chat_line(&format!(
                    "[{}] Offline: connect with `--state-dir <path>`.",
                    cmd.trim_start_matches('/')
                ));
                return TuiLoopAction::Continue;
            };
            let phase = match cmd {
                "/stage-revert" => srx_proto::RevertPhaseDto::Stage,
                "/clear-revert" => srx_proto::RevertPhaseDto::Clear,
                _ => srx_proto::RevertPhaseDto::Commit,
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line(&format!(
                            "[{}] No active durable session.",
                            cmd.trim_start_matches('/')
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.revert_chat(&first.session_id, phase) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[{}] {} ({}) turns={}",
                            cmd.trim_start_matches('/'),
                            r.status,
                            first.session_id,
                            r.affected_turns
                        )),
                        Err(e) => {
                            app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/')))
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/'))),
            }
            return TuiLoopAction::Continue;
        }
        "/diff-comments" => {
            let Some(b) = bridge else {
                app.push_chat_line("[diff-comments] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            match parts.next() {
                Some("add") => {
                    let (Some(raw_path), Some(raw_line)) = (parts.next(), parts.next()) else {
                        app.push_chat_line(
                            "[diff-comments] Usage: /diff-comments add <path> <line> <body>",
                        );
                        return TuiLoopAction::Continue;
                    };
                    let Some(line) = raw_line.parse::<u32>().ok().filter(|&n| n >= 1) else {
                        app.push_chat_line(
                            "[diff-comments] Usage: /diff-comments add <path> <line> <body>",
                        );
                        return TuiLoopAction::Continue;
                    };
                    let raw_body = parts.collect::<Vec<_>>().join(" ");
                    let raw_body = raw_body.trim();
                    if raw_body.is_empty() {
                        app.push_chat_line(
                            "[diff-comments] Usage: /diff-comments add <path> <line> <body>",
                        );
                        return TuiLoopAction::Continue;
                    }
                    let Some(file_path) = sanitize_tui_diff_comment_path(raw_path) else {
                        app.push_chat_line("[diff-comments] Refused: invalid relative path.");
                        return TuiLoopAction::Continue;
                    };
                    let validated_body = match validate_tui_diff_comment_body(raw_body) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[diff-comments] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    let body = app.scrub_text(&validated_body).trim().to_owned();
                    if body.is_empty() {
                        app.push_chat_line(
                            "[diff-comments] Usage: /diff-comments add <path> <line> <body>",
                        );
                        return TuiLoopAction::Continue;
                    }
                    let content_hash = srx_policy::hub::sha256_hex_lower(
                        format!("{file_path}:{line}:{body}").as_bytes(),
                    );
                    let req = srx_proto::DiffCommentAddReq {
                        worktree_id: None,
                        file_path,
                        content_hash,
                        line_start: line,
                        line_end: line,
                        author: "tui".to_owned(),
                        body,
                        session_id: app.active_chat_session_id.clone(),
                    };
                    match b.add_diff_comment(&req) {
                        Ok(saved) => {
                            app.push_chat_line(&format!(
                                "[diff-comments] added {} {}:L{} ({})",
                                app.scrub_text(&saved.annotation_id),
                                app.scrub_text(&saved.file_path),
                                saved.line_start,
                                app.scrub_text(&saved.body)
                            ));
                            app.diff_review.comments.push(saved);
                        }
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                Some("resolve") => {
                    let Some(aid) = parts.next() else {
                        app.push_chat_line("[diff-comments] Usage: /diff-comments resolve <id>");
                        return TuiLoopAction::Continue;
                    };
                    let aid = match validate_tui_opencode_id(aid) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[diff-comments] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    match b.resolve_diff_comment(&aid, true) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[diff-comments] resolved {} (updated={})",
                            app.scrub_text(&r.annotation_id),
                            r.updated
                        )),
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                Some("reopen") => {
                    let Some(aid) = parts.next() else {
                        app.push_chat_line("[diff-comments] Usage: /diff-comments reopen <id>");
                        return TuiLoopAction::Continue;
                    };
                    let aid = match validate_tui_opencode_id(aid) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[diff-comments] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    match b.resolve_diff_comment(&aid, false) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[diff-comments] reopened {} (updated={})",
                            app.scrub_text(&r.annotation_id),
                            r.updated
                        )),
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                Some("send") => {
                    let Some(raw_aid) = parts.next() else {
                        app.push_chat_line(
                            "[diff-comments] Usage: /diff-comments send <id> [session_id]",
                        );
                        return TuiLoopAction::Continue;
                    };
                    let aid = match validate_tui_opencode_id(raw_aid) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[diff-comments] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    let Some(raw_sid) = parts.next().or(app.active_chat_session_id.as_deref())
                    else {
                        app.push_chat_line("[diff-comments] No active session; pass <session_id>.");
                        return TuiLoopAction::Continue;
                    };
                    let sid = match validate_tui_opencode_id(raw_sid) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[diff-comments] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    let req = srx_proto::DiffCommentSendReq {
                        annotation_id: aid,
                        session_id: sid,
                        delivery_mode: srx_proto::InboxDeliveryMode::Steer,
                    };
                    match b.send_diff_comment(&req) {
                        Ok(resp) => {
                            if let Some(slot) = app
                                .diff_review
                                .comments
                                .iter_mut()
                                .find(|c| c.annotation_id == resp.annotation_id)
                            {
                                slot.anchor_status = Some(resp.anchor_status.clone());
                                slot.anchored_line_start = Some(resp.line_start);
                                slot.anchored_line_end = Some(resp.line_end);
                            }
                            app.push_chat_line(&format!(
                                "[diff-comments] sent {} -> inbox#{} ({} L{}-L{})",
                                app.scrub_text(&resp.annotation_id),
                                resp.inbox_id,
                                resp.anchor_status,
                                resp.line_start,
                                resp.line_end
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
                sub => {
                    let filter = if sub == Some("list") {
                        match parts.next() {
                            Some(raw_path) => match sanitize_tui_diff_comment_path(raw_path) {
                                Some(p) => Some(p),
                                None => {
                                    app.push_chat_line(
                                        "[diff-comments] Refused: invalid relative path.",
                                    );
                                    return TuiLoopAction::Continue;
                                }
                            },
                            None => None,
                        }
                    } else {
                        None
                    };
                    match b.list_diff_comments(filter) {
                        Ok(rows) if rows.is_empty() => {
                            app.diff_review.comments.clear();
                            app.push_chat_line("[diff-comments] No inline diff comments.");
                        }
                        Ok(rows) => {
                            app.push_chat_line(&format!(
                                "[diff-comments] {} diff comment(s):",
                                rows.len()
                            ));
                            for c in rows.iter().take(16) {
                                let res_tag = if c.resolved { " [resolved]" } else { "" };
                                let eff_start = c.anchored_line_start.unwrap_or(c.line_start);
                                let eff_end = c.anchored_line_end.unwrap_or(c.line_end);
                                let anchor_tag = c.anchor_status.as_deref().unwrap_or("anchored");
                                app.push_chat_line(&format!(
                                    "  [{}] {}:{}-{} ({}) [{}]{} {}",
                                    app.scrub_text(&c.annotation_id),
                                    app.scrub_text(&c.file_path),
                                    eff_start,
                                    eff_end,
                                    anchor_tag,
                                    app.scrub_text(&c.author),
                                    res_tag,
                                    app.scrub_text(&c.body)
                                ));
                            }
                            app.diff_review.comments = rows;
                        }
                        Err(e) => app.push_chat_line(&format!("[diff-comments] {e}")),
                    }
                }
            }
            return TuiLoopAction::Continue;
        }
        "/init" => {
            let Some(b) = bridge else {
                app.push_chat_line("[init] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if app.live_chat.is_some() {
                app.push_chat_line(
                    "[init] Wait for the active turn to finish before running /init.",
                );
                return TuiLoopAction::Continue;
            }
            let prompt = build_init_agents_md_prompt(rest);
            app.push_chat_line("[init] Analyzing repository to create or update AGENTS.md...");
            start_live_chat(app, b, workspace_root, &prompt);
            return TuiLoopAction::Continue;
        }
        "/todos" => {
            let Some(b) = bridge else {
                app.push_chat_line("[todos] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let sid = app.active_chat_session_id.clone().or_else(|| {
                let repo_id = canonical_tui_repo_id(workspace_root);
                b.list_chat_sessions()
                    .ok()
                    .and_then(|rows| newest_repo_chat(&rows, repo_id.as_deref()))
            });
            let Some(sid) = sid else {
                app.push_chat_line("[todos] No active durable session.");
                return TuiLoopAction::Continue;
            };
            match crate::daemon::read_cuj1_session_todos(b.state_dir(), &sid) {
                Some(items) if !items.is_empty() => {
                    let clean_sid = app.scrub_text(&sid);
                    let total = items.len();
                    app.push_chat_line(&format!("[todos] {total} item(s) in {clean_sid}:"));
                    for item in items.into_iter().take(64) {
                        app.push_chat_line(&format!("  {}", app.scrub_text(&item)));
                    }
                    if total > 64 {
                        app.push_chat_line(&format!("  ... ({} more)", total - 64));
                    }
                }
                _ => app.push_chat_line("[todos] No tasks recorded for active session."),
            }
            return TuiLoopAction::Continue;
        }
        "/resume" => {
            let Some(b) = bridge else {
                app.push_chat_line("[resume] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.trim().is_empty() {
                app.push_chat_line("[resume] Usage: /resume <session-id-prefix-or-title>");
                return TuiLoopAction::Continue;
            }
            let needle = match validate_tui_search_needle(rest) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[resume] Refused: {msg}."));
                    return TuiLoopAction::Continue;
                }
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let matched = rows.iter().find(|r| {
                        let id_l = r.session_id.to_ascii_lowercase();
                        id_l == needle
                            || id_l.starts_with(&needle)
                            || r.title.to_ascii_lowercase().contains(&needle)
                    });
                    if let Some(m) = matched {
                        select_chat_session(app, &m.session_id);
                        if !m.agent_mode.trim().is_empty() {
                            app.active_mode = m.agent_mode.clone();
                        }
                        let turn_tag = match b.get_chat_session(&m.session_id) {
                            Ok(detail) => {
                                let count = detail.nodes.len();
                                replay_session_nodes_into_chat(app, &detail.nodes);
                                refresh_tui_diff_review(app, Some(b), false);
                                format!(" [{count} turn(s)]")
                            }
                            Err(_) => String::new(),
                        };
                        let title_tag = if m.title.is_empty() {
                            String::new()
                        } else {
                            format!(" \"{}\"", app.scrub_text(&m.title))
                        };
                        app.push_chat_line(&format!(
                            "[resume] active session set to {} ({}){}{}",
                            app.scrub_text(&m.session_id),
                            app.scrub_text(&m.agent_mode),
                            title_tag,
                            turn_tag
                        ));
                    } else {
                        app.push_chat_line(&format!("[resume] No session matches '{rest}'."));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[resume] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/rename" => {
            let Some(b) = bridge else {
                app.push_chat_line("[rename] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let new_title = match validate_tui_session_title(rest) {
                Ok(t) => t,
                Err(msg) => {
                    app.push_chat_line(&format!("[rename] {msg}"));
                    return TuiLoopAction::Continue;
                }
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(active) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[rename] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: active.session_id.clone(),
                        title: Some(new_title),
                        archived: None,
                        agent_mode: None,
                    }) {
                        Ok(updated) => app.push_chat_line(&format!(
                            "[rename] {} -> {}",
                            app.scrub_text(&updated.session_id),
                            app.scrub_text(&updated.title)
                        )),
                        Err(e) => app.push_chat_line(&format!("[rename] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[rename] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/unarchive" => {
            let Some(b) = bridge else {
                app.push_chat_line("[unarchive] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.trim().is_empty() {
                app.push_chat_line("[unarchive] Usage: /unarchive <session-id-or-prefix>");
                return TuiLoopAction::Continue;
            }
            let needle = match validate_tui_search_needle(rest) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[unarchive] Refused: {msg}."));
                    return TuiLoopAction::Continue;
                }
            };
            match b.list_chat_sessions_with_archived(true) {
                Ok(rows) => {
                    let matched = rows.iter().find(|r| {
                        let id_l = r.session_id.to_ascii_lowercase();
                        r.archived && (id_l == needle || id_l.starts_with(&needle))
                    });
                    let Some(target) = matched else {
                        app.push_chat_line(&format!(
                            "[unarchive] No archived session matches '{rest}'."
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: target.session_id.clone(),
                        title: None,
                        archived: Some(false),
                        agent_mode: None,
                    }) {
                        Ok(restored) => {
                            select_chat_session(app, &restored.session_id);
                            app.push_chat_line(&format!(
                                "[unarchive] restored {}",
                                app.scrub_text(&restored.session_id)
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[unarchive] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[unarchive] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/new" => {
            let Some(b) = bridge else {
                app.push_chat_line("[new] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let agent_mode = if rest.is_empty() {
                None
            } else {
                match rest.to_ascii_lowercase().as_str() {
                    "build" => Some("Build".to_owned()),
                    "plan" => Some("Plan".to_owned()),
                    "general" => Some("General".to_owned()),
                    "explore" => Some("Explore".to_owned()),
                    other => {
                        app.push_chat_line(&format!(
                            "[new] Unknown agent mode '{other}' (use Build, Plan, General, Explore)."
                        ));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                agent_mode,
                repo_id: canonical_tui_repo_id(workspace_root),
                ..srx_proto::ChatSessionCreateReq::default()
            }) {
                Ok(s) => {
                    select_chat_session(app, &s.session_id);
                    if !s.agent_mode.trim().is_empty() {
                        app.active_mode = s.agent_mode.clone();
                    }
                    app.chat_lines.clear();
                    app.push_chat_line(&format!(
                        "[new] created {} ({})",
                        app.scrub_text(&s.session_id),
                        app.scrub_text(&s.agent_mode)
                    ));
                }
                Err(e) => app.push_chat_line(&format!("[new] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/agent" => {
            let Some(b) = bridge else {
                app.push_chat_line("[agent] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                app.push_chat_line(
                    "[agent] Available modes: Build, Plan, General, Explore (`/agent <mode>`).",
                );
            } else {
                let mode = match rest.to_ascii_lowercase().as_str() {
                    "build" => Some("Build"),
                    "plan" => Some("Plan"),
                    "general" => Some("General"),
                    "explore" => Some("Explore"),
                    _ => None,
                };
                match mode {
                    Some(canonical) => {
                        let existing_sid = app.active_chat_session_id.clone().or_else(|| {
                            b.list_chat_sessions().ok().and_then(|rows| {
                                resolve_active_chat_session(app, &rows)
                                    .map(|r| r.session_id.clone())
                            })
                        });
                        let reply = if let Some(session_id) = existing_sid {
                            b.update_chat_session(&srx_proto::ChatSessionUpdateReq {
                                session_id,
                                title: None,
                                archived: None,
                                agent_mode: Some(canonical.to_owned()),
                            })
                        } else {
                            b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                                agent_mode: Some(canonical.to_owned()),
                                repo_id: canonical_tui_repo_id(workspace_root),
                                ..srx_proto::ChatSessionCreateReq::default()
                            })
                        };
                        match reply {
                            Ok(record) => apply_agent_mode_reply(app, canonical, &record),
                            Err(e) => app.push_chat_line(&format!("[agent] {e}")),
                        }
                    }
                    None => app.push_chat_line(
                        "[agent] Invalid mode. Use Build, Plan, General, or Explore.",
                    ),
                }
            }
            return TuiLoopAction::Continue;
        }
        "/move" => {
            let Some(b) = bridge else {
                app.push_chat_line("[move] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(raw_target_repo_id) = parts.next() else {
                app.push_chat_line("[move] Usage: /move <target_repo_id> [<session_id>]");
                return TuiLoopAction::Continue;
            };
            let target_repo_id = match validate_tui_session_move_target(raw_target_repo_id) {
                Ok(t) => t,
                Err(msg) => {
                    app.push_chat_line(&format!("[move] {msg}"));
                    return TuiLoopAction::Continue;
                }
            };
            let session_id = if let Some(explicit) = parts.next() {
                match validate_tui_opencode_id(explicit) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[move] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                }
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[move] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[move] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.move_chat_session(&srx_proto::ChatSessionMoveReq {
                session_id: session_id.clone(),
                target_repo_id: target_repo_id.clone(),
            }) {
                Ok(moved) => app.push_chat_line(&format!(
                    "[move] {} -> {} (moved={moved})",
                    app.scrub_text(&session_id),
                    app.scrub_text(&target_repo_id)
                )),
                Err(e) => app.push_chat_line(&format!("[move] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/delete" => {
            let Some(b) = bridge else {
                app.push_chat_line("[delete] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let session_id = if !rest.is_empty() {
                match validate_tui_opencode_id(rest) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[delete] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                }
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[delete] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[delete] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.delete_chat_session(&session_id) {
                Ok(()) => app.push_chat_line(&format!(
                    "[delete] archived {}",
                    app.scrub_text(&session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[delete] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/import" => {
            let Some(b) = bridge else {
                app.push_chat_line("[import] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                app.push_chat_line("[import] Usage: /import <sanitized-export.json>");
                return TuiLoopAction::Continue;
            }
            let path = Path::new(rest);
            const MAX_IMPORT_BYTES: u64 = 512 * 1024;
            let raw =
                match srx_sys::read_regular_file_capped(path, MAX_IMPORT_BYTES, "chat snapshot") {
                    Ok(bytes) => bytes,
                    Err(srx_sys::SysError::PathTraversal(_)) => {
                        app.push_chat_line(
                            "[import] Refused: path must be a regular non-symlink file.",
                        );
                        return TuiLoopAction::Continue;
                    }
                    Err(e) => {
                        app.push_chat_line(&format!("[import] Refused: {e}"));
                        return TuiLoopAction::Continue;
                    }
                };
            let snapshot: srx_proto::ChatSessionExportResp = match serde_json::from_slice(&raw) {
                Ok(s) => s,
                Err(e) => {
                    app.push_chat_line(&format!("[import] Invalid snapshot JSON: {e}"));
                    return TuiLoopAction::Continue;
                }
            };
            if let Err(msg) = validate_tui_session_import(&snapshot) {
                app.push_chat_line(&format!("[import] Refused: {msg}."));
                return TuiLoopAction::Continue;
            }
            match b.import_chat_session(&snapshot) {
                Ok(s) => app.push_chat_line(&format!(
                    "[import] imported {} (tainted={})",
                    app.scrub_text(&s.session_id),
                    s.tainted
                )),
                Err(e) => app.push_chat_line(&format!("[import] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/cancel-inbox" => {
            let Some(b) = bridge else {
                app.push_chat_line("[cancel-inbox] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(inbox_raw) = parts.next() else {
                app.push_chat_line("[cancel-inbox] Usage: /cancel-inbox <inbox_id> [<session_id>]");
                return TuiLoopAction::Continue;
            };
            let Ok(inbox_id) = inbox_raw.parse::<i64>() else {
                app.push_chat_line("[cancel-inbox] inbox_id must be an integer.");
                return TuiLoopAction::Continue;
            };
            if inbox_id <= 0 {
                app.push_chat_line("[cancel-inbox] Refused: inbox_id must be positive.");
                return TuiLoopAction::Continue;
            }
            let session_id = if let Some(explicit) = parts.next() {
                match validate_tui_opencode_id(explicit) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[cancel-inbox] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                }
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[cancel-inbox] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[cancel-inbox] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.cancel_chat_inbox(&srx_proto::ChatInboxCancelReq {
                session_id: session_id.clone(),
                inbox_id,
            }) {
                Ok(cancelled) => app.push_chat_line(&format!(
                    "[cancel-inbox] session={} inbox_id={inbox_id} cancelled={cancelled}",
                    app.scrub_text(&session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[cancel-inbox] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/themes" => {
            app.picker = Some(crate::opencode::PickerModal::open(
                crate::opencode::PickerKind::ThemePicker,
                &app.sessions,
            ));
            app.push_chat_line(&format!(
                "[themes] {} WCAG JSON themes available (`/theme <slug>`).",
                crate::theme::BUILTIN_JSON_THEME_COUNT
            ));
            return TuiLoopAction::Continue;
        }
        "/fork" => {
            let Some(b) = bridge else {
                app.push_chat_line("[fork] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let parent_id = if !rest.is_empty() {
                match validate_tui_opencode_id(rest) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[fork] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                }
            } else {
                match b.list_chat_sessions() {
                    Ok(rows) => match resolve_active_chat_session(app, &rows) {
                        Some(first) => first.session_id.clone(),
                        None => {
                            app.push_chat_line("[fork] No active durable session.");
                            return TuiLoopAction::Continue;
                        }
                    },
                    Err(e) => {
                        app.push_chat_line(&format!("[fork] {e}"));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                parent_session_id: Some(parent_id.clone()),
                ..srx_proto::ChatSessionCreateReq::default()
            }) {
                Ok(child) => app.push_chat_line(&format!(
                    "[fork] forked {} -> {}",
                    app.scrub_text(&parent_id),
                    app.scrub_text(&child.session_id)
                )),
                Err(e) => app.push_chat_line(&format!("[fork] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/stats" => {
            let Some(b) = bridge else {
                app.push_chat_line("[stats] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let sessions_n = b.list_chat_sessions().map_or(0, |v| v.len());
            let pins_n = b
                .sync_pins(&srx_proto::PinSyncReq::default())
                .map_or(0, |r| r.pinned_ids.len());
            let comments_n = b.list_diff_comments(None).map_or(0, |v| v.len());
            let machines_n = b.list_machines().map_or(0, |v| v.len());
            app.push_chat_line(&format!(
                "[stats] sessions={sessions_n} pins={pins_n} comments={comments_n} machines={machines_n}"
            ));
            return TuiLoopAction::Continue;
        }
        "/sessions" => {
            let Some(b) = bridge else {
                app.push_chat_line("[sessions] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let mut include_archived = false;
            let mut query_parts = Vec::new();
            for tok in rest.split_whitespace() {
                if tok == "--archived" {
                    include_archived = true;
                } else {
                    query_parts.push(tok);
                }
            }
            let query_str = query_parts.join(" ");
            let q = if query_str.trim().is_empty() {
                String::new()
            } else {
                match validate_tui_search_needle(&query_str) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[sessions] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.list_chat_sessions_with_archived(include_archived) {
                Ok(rows) if rows.is_empty() => {
                    app.push_chat_line("[sessions] No durable chat sessions yet.");
                }
                Ok(rows) => {
                    let filtered: Vec<_> = if q.is_empty() {
                        rows.iter().collect()
                    } else {
                        rows.iter()
                            .filter(|r| {
                                r.session_id.to_ascii_lowercase().contains(&q)
                                    || r.title.to_ascii_lowercase().contains(&q)
                                    || r.agent_mode.to_ascii_lowercase().contains(&q)
                                    || r.repo_id.to_ascii_lowercase().contains(&q)
                                    || r.parent_session_id
                                        .as_deref()
                                        .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                            })
                            .collect()
                    };
                    if q.is_empty() {
                        app.push_chat_line(&format!(
                            "[sessions] {} durable session(s):",
                            filtered.len()
                        ));
                    } else {
                        app.push_chat_line(&format!(
                            "[sessions] {} matching session(s) for '{query_str}':",
                            filtered.len()
                        ));
                    }
                    for bucket in ["blocked", "ready", "active", "failed"] {
                        let grouped: Vec<_> = filtered
                            .iter()
                            .copied()
                            .filter(|row| session_action_bucket(b.state_dir(), row) == bucket)
                            .collect();
                        if grouped.is_empty() {
                            continue;
                        }
                        app.push_chat_line(&format!("  {bucket}:"));
                        for row in grouped.into_iter().take(16) {
                            let parent_tag = row
                                .parent_session_id
                                .as_deref()
                                .filter(|p| !p.is_empty())
                                .map(|p| format!(" forked_from={}", &p[..p.len().min(8)]))
                                .unwrap_or_default();
                            let arch_tag = if row.archived { " [archived]" } else { "" };
                            let title_tag = if row.title.is_empty() {
                                String::new()
                            } else {
                                format!(" \"{}\"", app.scrub_text(&row.title))
                            };
                            app.push_chat_line(&format!(
                                "    {} ({}){} [{}]{}{}",
                                app.scrub_text(&row.session_id),
                                app.scrub_text(&row.agent_mode),
                                title_tag,
                                app.scrub_text(&row.repo_id),
                                app.scrub_text(&parent_tag),
                                arch_tag,
                            ));
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[sessions] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/find" => {
            let Some(b) = bridge else {
                app.push_chat_line("[find] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.trim().is_empty() {
                app.push_chat_line("[find] Usage: /find <query>");
                return TuiLoopAction::Continue;
            }
            let q = match validate_tui_search_needle(rest) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[find] Refused: {msg}."));
                    return TuiLoopAction::Continue;
                }
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[find] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    let short_sid = &first.session_id[..first.session_id.len().min(8)];
                    match b.get_chat_session(&first.session_id) {
                        Ok(detail) => {
                            let matches: Vec<_> = detail
                                .nodes
                                .iter()
                                .filter(|n| {
                                    n.content.to_ascii_lowercase().contains(&q)
                                        || n.role.to_ascii_lowercase().contains(&q)
                                })
                                .collect();
                            app.push_chat_line(&format!(
                                "[find] {} matching node(s) in {short_sid}:",
                                matches.len()
                            ));
                            for node in matches.into_iter().take(16) {
                                let taint = if node.tainted { "[tainted]" } else { "" };
                                app.push_chat_line(&format!(
                                    "  [turn {}] {}{}: {}",
                                    node.turn_index,
                                    app.scrub_text(&node.role),
                                    taint,
                                    app.scrub_text(&node.content),
                                ));
                            }
                        }
                        Err(e) => app.push_chat_line(&format!("[find] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[find] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/undo" | "/redo" => {
            let Some(b) = bridge else {
                app.push_chat_line(&format!(
                    "[{}] Offline: connect with `--state-dir <path>`.",
                    cmd.trim_start_matches('/')
                ));
                return TuiLoopAction::Continue;
            };
            let phase = if cmd == "/undo" {
                srx_proto::RevertPhaseDto::Undo
            } else {
                srx_proto::RevertPhaseDto::Redo
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line(&format!(
                            "[{}] No active durable session.",
                            cmd.trim_start_matches('/')
                        ));
                        return TuiLoopAction::Continue;
                    };
                    match b.revert_chat(&first.session_id, phase) {
                        Ok(r) => {
                            if let Ok(detail) = b.get_chat_session(&first.session_id) {
                                replay_session_nodes_into_chat(app, &detail.nodes);
                            }
                            refresh_tui_diff_review(app, Some(b), false);
                            app.push_chat_line(&format!(
                                "[{}] {} ({}) turns={}",
                                r.phase, r.status, first.session_id, r.affected_turns
                            ));
                        }
                        Err(e) => {
                            app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/')))
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[{}] {e}", cmd.trim_start_matches('/'))),
            }
            return TuiLoopAction::Continue;
        }
        "/edit" => {
            let prompt = rest.trim();
            if prompt.is_empty() {
                app.push_chat_line("[edit] Usage: /edit <prompt>");
                return TuiLoopAction::Continue;
            }
            if let Err(err) = app.editor.open_inline_edit(prompt) {
                app.push_chat_line(&format!("[edit] {err}"));
                return TuiLoopAction::Continue;
            }
            let Some(b) = bridge else {
                if let Some(session) = app.editor.inline_edit.as_mut() {
                    session.fail("Inline edits require a running Sharbh daemon.");
                }
                app.push_chat_line(
                    "[edit] Unavailable offline: start the Sharbh daemon to run inline edits.",
                );
                return TuiLoopAction::Continue;
            };
            let full_text = app.editor.text();
            let mut context_window = String::new();
            for ch in full_text.chars() {
                if context_window.len().saturating_add(ch.len_utf8())
                    > srx_proto::MAX_INLINE_EDIT_CONTEXT_BYTES
                {
                    break;
                }
                context_window.push(ch);
            }
            let matcher = srx_policy::LinearSecretMatcher::default();
            let (redacted_prompt, _) = srx_policy::SecretMatcher::redact(&matcher, prompt);
            let (redacted_ctx, _) = srx_policy::SecretMatcher::redact(&matcher, &context_window);
            let digest = srx_proto::ContentDigest::compute(redacted_ctx.as_bytes());
            let mut context_blake3_hex = String::with_capacity(64);
            for byte in digest.0 {
                use std::fmt::Write as _;
                let _ = write!(&mut context_blake3_hex, "{byte:02x}");
            }
            let line_start = app.editor.current_line().saturating_add(1);
            let req = srx_proto::InlineEditStartReq {
                file_path: app.editor.rel_path.clone(),
                base_rev: srx_editor::TextBuffer::rev(&app.editor.session.buffer).0,
                line_start,
                line_end: line_start,
                context_window: redacted_ctx,
                context_blake3_hex,
                prompt: redacted_prompt,
                provenance: srx_proto::InlineEditProvenanceKind::HumanApproved,
            };
            match b.start_inline_edit(&req) {
                Ok(resp) if resp.accepted => {
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.begin_streaming(
                            resp.change_id.clone(),
                            srx_editor::InlineEditSource::HumanInline,
                        );
                    }
                    app.push_chat_line(&format!(
                        "[edit] streaming ({}, audit={})",
                        resp.change_id, resp.audit_event_id
                    ));
                }
                Ok(resp) => {
                    let reason = resp
                        .deny_reason
                        .unwrap_or_else(|| "Inline edit requires approval.".to_owned());
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.mark_awaiting_approval(reason.clone());
                    }
                    app.push_chat_line(&format!("[edit] awaiting approval: {reason}"));
                }
                Err(e) => {
                    if let Some(session) = app.editor.inline_edit.as_mut() {
                        session.fail(e.clone());
                    }
                    app.push_chat_line(&format!("[edit] {e}"));
                }
            }
            return TuiLoopAction::Continue;
        }
        "/edit-accept" => {
            match app.editor.accept_inline_edit() {
                Ok(rev) => app.push_chat_line(&format!("[edit-accept] applied (rev={rev})")),
                Err(e) => app.push_chat_line(&format!("[edit-accept] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/edit-reject" => {
            let reason = (!rest.trim().is_empty()).then(|| rest.trim().to_owned());
            if let Some(change_id) = app.editor.reject_inline_edit(reason.clone()) {
                if let Some(b) = bridge {
                    let _ = b.cancel_inline_edit(&srx_proto::InlineEditCancelReq {
                        change_id: change_id.clone(),
                        reason,
                    });
                }
                app.push_chat_line(&format!("[edit-reject] canceled ({change_id})"));
            } else {
                app.push_chat_line("[edit-reject] cleared");
            }
            return TuiLoopAction::Continue;
        }
        "/compact" => {
            let Some(b) = bridge else {
                app.push_chat_line("[compact] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[compact] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.compact_chat(&first.session_id) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[compact] compacted={} saved_tokens={}",
                            r.compacted_nodes, r.saved_tokens
                        )),
                        Err(e) => app.push_chat_line(&format!("[compact] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[compact] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/pins" => {
            let Some(b) = bridge else {
                app.push_chat_line("[pins] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let req = if parts.is_empty() {
                srx_proto::PinSyncReq::default()
            } else if parts[0] == "toggle" && parts.len() == 2 {
                let target = match validate_tui_opencode_id(parts[1]) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[pins] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                };
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Toggle,
                    session_ids: vec![target],
                }
            } else if (parts[0] == "up" || parts[0] == "down") && parts.len() == 2 {
                let target = match validate_tui_opencode_id(parts[1]) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[pins] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                };
                let mut ids = match b.sync_pins(&srx_proto::PinSyncReq::default()) {
                    Ok(r) => r.pinned_ids,
                    Err(e) => {
                        app.push_chat_line(&format!("[pins] {e}"));
                        return TuiLoopAction::Continue;
                    }
                };
                if let Some(pos) = ids.iter().position(|id| id == &target) {
                    if parts[0] == "up" && pos > 0 {
                        ids.swap(pos - 1, pos);
                    } else if parts[0] == "down" && pos + 1 < ids.len() {
                        ids.swap(pos, pos + 1);
                    }
                }
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Replace,
                    session_ids: ids,
                }
            } else {
                let session_ids = match validate_tui_pin_ids(&parts) {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[pins] Refused: {msg}."));
                        return TuiLoopAction::Continue;
                    }
                };
                srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Replace,
                    session_ids,
                }
            };
            match b.sync_pins(&req) {
                Ok(r) => app.push_chat_line(&format!(
                    "[pins] rev={} count={}",
                    r.revision,
                    r.pinned_ids.len()
                )),
                Err(e) => app.push_chat_line(&format!("[pins] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/machines" => {
            let Some(b) = bridge else {
                app.push_chat_line("[machines] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                match b.list_machines() {
                    Ok(rows) if rows.is_empty() => {
                        app.push_chat_line("[machines] No remote machines configured.");
                    }
                    Ok(rows) => {
                        app.push_chat_line(&format!("[machines] {} configured:", rows.len()));
                        for m in rows.iter().take(16) {
                            app.push_chat_line(&format!(
                                "  {} ({}) {}",
                                app.scrub_text(&m.label),
                                app.scrub_text(&m.transport),
                                app.scrub_text(&m.host)
                            ));
                        }
                    }
                    Err(e) => app.push_chat_line(&format!("[machines] {e}")),
                }
            } else {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                match parts.as_slice() {
                    ["add", label, transport, host] => {
                        let Some((clean_label, clean_transport, clean_host)) =
                            validate_tui_machine_add(label, transport, host)
                        else {
                            app.push_chat_line(
                                "[machines] Refused: invalid label, transport (ssh|wsl|relay|iroh), or host.",
                            );
                            return TuiLoopAction::Continue;
                        };
                        match b.manage_machine(&srx_proto::MachineManageReq {
                            action: "add".to_owned(),
                            machine_id: None,
                            label: clean_label.clone(),
                            transport: clean_transport,
                            host: clean_host,
                            user: None,
                        }) {
                            Ok(rows) => app.push_chat_line(&format!(
                                "[machines] add '{}' ok ({} configured).",
                                app.scrub_text(&clean_label),
                                rows.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[machines] {e}")),
                        }
                    }
                    ["remove", label] | ["remove", label, _, _] => {
                        let clean_label = match validate_tui_machine_label(label) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[machines] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        match b.manage_machine(&srx_proto::MachineManageReq {
                            action: "remove".to_owned(),
                            machine_id: None,
                            label: clean_label.clone(),
                            transport: String::new(),
                            host: String::new(),
                            user: None,
                        }) {
                            Ok(rows) => app.push_chat_line(&format!(
                                "[machines] remove '{}' ok ({} configured).",
                                app.scrub_text(&clean_label),
                                rows.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[machines] {e}")),
                        }
                    }
                    _ => {
                        app.push_chat_line(
                            "[machines] Usage: /machines [add <label> <transport> <host> | remove <label>]",
                        );
                    }
                }
            }
            return TuiLoopAction::Continue;
        }
        "/review" => {
            let Some(b) = bridge else {
                app.push_chat_line("[review] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            if rest.is_empty() {
                app.review_route.active = true;
                match crate::review::refresh_review_state(&mut app.review_route, b, "default", 50) {
                    Ok(()) => {
                        for line in app.review_route.summary_lines() {
                            app.push_chat_line(&line);
                        }
                    }
                    Err(proof_err) => {
                        app.review_route.active = false;
                        match b.list_diff_comments(None) {
                            Ok(rows) if rows.is_empty() => {
                                app.push_chat_line(&format!(
                                    "[review] No inline diff comments (proof view unavailable: {proof_err})."
                                ));
                            }
                            Ok(rows) => {
                                app.push_chat_line(&format!(
                                    "[review] {} diff comment(s):",
                                    rows.len()
                                ));
                                for c in rows.iter().take(16) {
                                    let res_tag = if c.resolved { " [resolved]" } else { "" };
                                    app.push_chat_line(&format!(
                                        "  {}:{}-{} [{}]{} {}",
                                        app.scrub_text(&c.file_path),
                                        c.line_start,
                                        c.line_end,
                                        app.scrub_text(&c.author),
                                        res_tag,
                                        app.scrub_text(&c.body)
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[review] {e}")),
                        }
                    }
                }
            } else if matches!(rest.trim(), "close" | "off") {
                app.review_route.active = false;
                app.review_route.disposition_prompt_open = false;
                app.push_chat_line("[review] Closed proof review view.");
            } else {
                let mut parts = rest.splitn(2, char::is_whitespace);
                let raw_path = parts.next().unwrap_or_default().trim();
                let raw_body = parts.next().unwrap_or_default().trim();
                if raw_path.is_empty() || raw_body.is_empty() {
                    app.push_chat_line("[review] Usage: /review [<file> <body>]");
                } else if let Some(safe_path) = sanitize_tui_diff_comment_path(raw_path) {
                    let validated_body = match validate_tui_diff_comment_body(raw_body) {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[review] Refused: {msg}."));
                            return TuiLoopAction::Continue;
                        }
                    };
                    let clean_body = app.scrub_text(&validated_body).trim().to_owned();
                    if clean_body.is_empty() {
                        app.push_chat_line("[review] Usage: /review [<file> <body>]");
                    } else {
                        let content_hash = srx_policy::hub::sha256_hex_lower(
                            format!("{safe_path}:1:{clean_body}").as_bytes(),
                        );
                        match b.add_diff_comment(&srx_proto::DiffCommentAddReq {
                            worktree_id: None,
                            file_path: safe_path,
                            content_hash,
                            line_start: 1,
                            line_end: 1,
                            author: "tui-reviewer".to_owned(),
                            body: clean_body,
                            session_id: None,
                        }) {
                            Ok(c) => app.push_chat_line(&format!(
                                "[review] added {} on {}:{}",
                                app.scrub_text(&c.annotation_id),
                                app.scrub_text(&c.file_path),
                                c.line_start
                            )),
                            Err(e) => app.push_chat_line(&format!("[review] {e}")),
                        }
                    }
                } else {
                    app.push_chat_line("[review] Refused: invalid relative path.");
                }
            }
            return TuiLoopAction::Continue;
        }
        "/voice" => {
            let Some(b) = bridge else {
                app.push_chat_line("[voice] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let raw_transcript = if rest.is_empty() {
                "status check"
            } else {
                rest
            };
            let transcript = match validate_tui_voice_transcript(raw_transcript) {
                Ok(t) => t,
                Err(msg) => {
                    app.push_chat_line(&format!("[voice] {msg}"));
                    return TuiLoopAction::Continue;
                }
            };
            match b.voice_session(&srx_proto::VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some(transcript),
                audio_digest_hex: None,
                confidence_bps: 9_500,
            }) {
                Ok(v) => {
                    if let Some(reason) = v.blocked_reason {
                        app.push_chat_line(&format!(
                            "[voice] BLOCKED: {}",
                            app.scrub_text(&reason)
                        ));
                    } else if v.requires_confirmation {
                        app.push_chat_line(&format!(
                            "[voice] CONFIRM: {}",
                            app.scrub_text(&v.sanitized_transcript)
                        ));
                    } else {
                        app.push_chat_line(&format!(
                            "[voice] {}: {}",
                            app.scrub_text(&v.status),
                            app.scrub_text(&v.sanitized_transcript)
                        ));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[voice] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/export" => {
            let Some(b) = bridge else {
                app.push_chat_line("[export] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[export] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.export_chat(&first.session_id) {
                        Ok(exp) => match write_tui_session_export(
                            workspace_root,
                            rest,
                            &first.session_id,
                            &exp,
                        ) {
                            Ok(path) => app.push_chat_line(&format!(
                                "[export] wrote {} (sanitized={} sha256={} nodes={})",
                                app.scrub_text(&path.display().to_string()),
                                exp.sanitized,
                                app.scrub_text(&exp.sha256_hex),
                                exp.nodes.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[export] {e}")),
                        },
                        Err(e) => app.push_chat_line(&format!("[export] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[export] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/pair" => {
            let Some(b) = bridge else {
                app.push_chat_line("[pair] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let raw_surface = if rest.trim().is_empty() { "ios" } else { rest };
            let surface = match validate_tui_pair_surface(raw_surface) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[pair] Refused: {msg}."));
                    return TuiLoopAction::Continue;
                }
            };
            match b.create_pair_ticket(&surface, 120) {
                Ok(rec) => app.push_chat_line(&format!(
                    "[pair] sharbh://pair?device_id={}&code={}&surface={}",
                    app.scrub_text(&rec.id),
                    app.scrub_text(&rec.ticket_code),
                    app.scrub_text(&surface)
                )),
                Err(e) => app.push_chat_line(&format!("[pair] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/auth" => {
            let Some(b) = bridge else {
                app.push_chat_line("[auth] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            let trimmed_rest = rest.trim();
            if matches!(trimmed_rest, "rescan" | "list --rescan" | "--rescan") {
                match b.host_discovery_status(true) {
                    Ok(Some(snap)) => {
                        let debounced = snap.debounced;
                        let retry_after_ms = snap.retry_after_ms;
                        let _ = app.apply_host_discovery_snapshot(snap);
                        if let Ok(Some(rollup)) = b.host_usage_rollup(true) {
                            let _ = app.apply_host_usage_rollup(rollup);
                        }
                        if debounced {
                            app.push_chat_line(&format!(
                                "[auth] rescan debounced (retry_after_ms={retry_after_ms})"
                            ));
                        }
                        for line in app.format_host_discovery_summary_lines() {
                            app.push_chat_line(&format!("[auth] {line}"));
                        }
                    }
                    Ok(None) => app.push_chat_line(
                        "[auth] Connected srxd does not advertise host_discovery_v1.",
                    ),
                    Err(e) => app.push_chat_line(&format!("[auth] {e}")),
                }
                return TuiLoopAction::Continue;
            }
            let req = if rest.is_empty() {
                srx_proto::AuthProviderReq {
                    action: "list".to_owned(),
                    provider_id: None,
                    account_label: None,
                    keyring_ref: None,
                }
            } else {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                match parts.as_slice() {
                    ["login", provider, label, keyring_ref] => {
                        let clean_provider = match validate_tui_auth_ident(provider) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        let clean_label = match validate_tui_auth_ident(label) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        let clean_ref = match validate_tui_keyring_ref(keyring_ref) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        srx_proto::AuthProviderReq {
                            action: "login".to_owned(),
                            provider_id: Some(clean_provider),
                            account_label: Some(clean_label),
                            keyring_ref: Some(clean_ref),
                        }
                    }
                    ["switch", provider, label] => {
                        let clean_provider = match validate_tui_auth_ident(provider) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        let clean_label = match validate_tui_auth_ident(label) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        srx_proto::AuthProviderReq {
                            action: "switch".to_owned(),
                            provider_id: Some(clean_provider),
                            account_label: Some(clean_label),
                            keyring_ref: None,
                        }
                    }
                    ["logout", provider, label] => {
                        let clean_provider = match validate_tui_auth_ident(provider) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        let clean_label = match validate_tui_auth_ident(label) {
                            Ok(v) => v,
                            Err(msg) => {
                                app.push_chat_line(&format!("[auth] Refused: {msg}."));
                                return TuiLoopAction::Continue;
                            }
                        };
                        srx_proto::AuthProviderReq {
                            action: "logout".to_owned(),
                            provider_id: Some(clean_provider),
                            account_label: Some(clean_label),
                            keyring_ref: None,
                        }
                    }
                    _ => {
                        app.push_chat_line(
                            "[auth] Usage: /auth [rescan | login <provider> <label> <keychain://...> | switch <provider> <label> | logout <provider> <label>]",
                        );
                        return TuiLoopAction::Continue;
                    }
                }
            };
            match b.auth_provider(&req) {
                Ok(resp) => {
                    app.push_chat_line(&format!(
                        "[auth] status={} refs={}",
                        app.scrub_text(&resp.status),
                        resp.accounts.len()
                    ));
                    if rest.is_empty()
                        && let Ok(Some(snap)) = b.host_discovery_status(false)
                    {
                        let _ = app.apply_host_discovery_snapshot(snap);
                        if let Ok(Some(rollup)) = b.host_usage_rollup(false) {
                            let _ = app.apply_host_usage_rollup(rollup);
                        }
                        for line in app.format_host_discovery_summary_lines() {
                            app.push_chat_line(&format!("[auth] {line}"));
                        }
                    }
                }
                Err(e) => app.push_chat_line(&format!("[auth] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/interrupt" => {
            let Some(b) = bridge else {
                app.push_chat_line("[interrupt] Offline: connect with `--state-dir <path>`.");
                return TuiLoopAction::Continue;
            };
            match b.list_chat_sessions() {
                Ok(rows) => {
                    let Some(first) = resolve_active_chat_session(app, &rows) else {
                        app.push_chat_line("[interrupt] No active durable session.");
                        return TuiLoopAction::Continue;
                    };
                    match b.interrupt_chat(&first.session_id) {
                        Ok(()) => app.push_chat_line(&format!(
                            "[interrupt] requested for {}",
                            app.scrub_text(&first.session_id)
                        )),
                        Err(e) => app.push_chat_line(&format!("[interrupt] {e}")),
                    }
                }
                Err(e) => app.push_chat_line(&format!("[interrupt] {e}")),
            }
            return TuiLoopAction::Continue;
        }
        "/search" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[search] No workspace directory configured.");
                return TuiLoopAction::Continue;
            };
            let (case_sensitive, query) = if let Some(after) = rest.strip_prefix("-c") {
                if after.is_empty() {
                    (true, "")
                } else if after.starts_with(char::is_whitespace) {
                    (true, after.trim())
                } else {
                    (false, rest)
                }
            } else {
                (false, rest)
            };
            if query.is_empty() {
                app.push_chat_line("[search] Usage: /search [-c] <query>");
                return TuiLoopAction::Continue;
            }
            match search_tui_workspace(root, query, case_sensitive) {
                Ok((hits, files_scanned, truncated)) => {
                    let suffix = if truncated { " (truncated)" } else { "" };
                    app.push_chat_line(&format!(
                        "[search] Found {} matches in {files_scanned} files{suffix}.",
                        hits.len()
                    ));
                    for hit in hits.iter().take(MAX_SEARCH_DISPLAY_HITS) {
                        app.push_chat_line(&format!(
                            "  {}:{}: {}",
                            hit.rel_path,
                            hit.line,
                            hit.preview.trim()
                        ));
                    }
                    if hits.len() > MAX_SEARCH_DISPLAY_HITS {
                        app.push_chat_line(&format!(
                            "  ({} more matches omitted.)",
                            hits.len() - MAX_SEARCH_DISPLAY_HITS
                        ));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[search] {e}")),
            }
        }
        "/open" => {
            let Some(root) = workspace_root else {
                app.push_chat_line("[open] No workspace directory configured.");
                return TuiLoopAction::Continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(rel_path) = parts.next() else {
                app.push_chat_line("[open] Usage: /open <rel_path> [line]");
                return TuiLoopAction::Continue;
            };
            let start_line = match parts.next() {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => {
                        app.push_chat_line("[open] Line number must be a positive integer.");
                        return TuiLoopAction::Continue;
                    }
                },
                None => 1,
            };
            match read_tui_file_window(root, rel_path, start_line, DEFAULT_TUI_VIEW_LINES) {
                Ok(excerpt) => {
                    app.push_chat_line(&format!(
                        "[open] {} (from line {}, {} total lines)",
                        excerpt.rel_path, excerpt.start_line, excerpt.total_lines
                    ));
                    for (line_no, content) in excerpt.lines {
                        app.push_chat_line(&format!("{line_no:>4} | {content}"));
                    }
                }
                Err(e) => app.push_chat_line(&format!("[open] {e}")),
            }
        }
        "/diff-reject-all" => match app.diff_review.reject_all() {
            Ok(toast) => app.push_chat_line(&format!(
                "[diff] Rejected all hunks. Run /diff-undo within {} s to restore.",
                toast.ttl_ms / 1_000
            )),
            Err(e) => app.push_chat_line(&format!("[diff] {e}")),
        },
        "/diff-undo" => {
            let toast_id = app.diff_review.active_toast.as_ref().map(|t| t.toast_id);
            match toast_id {
                Some(id) => match app.diff_review.restore_toast(id) {
                    Ok(()) => app.push_chat_line("[diff] Restored rejected hunks."),
                    Err(e) => app.push_chat_line(&format!("[diff] {e}")),
                },
                None => app.push_chat_line("[diff] No active undo toast."),
            }
        }
        "/diff-scope" => {
            let next = match app.diff_review.scope {
                DiffScopeMode::LastTurnOnly => DiffScopeMode::CumulativeUnreviewed,
                DiffScopeMode::CumulativeUnreviewed => DiffScopeMode::LastTurnOnly,
            };
            app.diff_review.set_scope(next);
            let label = match next {
                DiffScopeMode::LastTurnOnly => "LastTurnOnly",
                DiffScopeMode::CumulativeUnreviewed => "CumulativeUnreviewed",
            };
            app.push_chat_line(&format!("[diff] Scope: {label}."));
            refresh_tui_diff_review(app, bridge, false);
        }
        "/diff-fold" => {
            let expanded = app.diff_review.toggle_boilerplate_hunks();
            if expanded {
                app.push_chat_line("[diff] Expanded boilerplate hunks.");
            } else {
                app.push_chat_line("[diff] Folded boilerplate hunks.");
            }
        }
        "/workers" | "/worker-status" | "/verify-self-test" | "/relay-probe" | "/mcp"
        | "/mcp-status" | "/mcp-probe" | "/mcp-grant" | "/mcp-revoke" | "/mcp-grants"
        | "/mcp-call" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_worker_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/wt-create" | "/wt-list" | "/wt-card" | "/wt-remove" | "/pty-spawn" | "/pty-write"
        | "/pty-read" | "/pty-kill" | "/approve" | "/deny" | "/gates" | "/gate-create"
        | "/gate-resolve" | "/orca" | "/run-create" | "/runs" | "/run-update" | "/run-stop"
        | "/run-resume" | "/run-complete" | "/task-create" | "/task-update" | "/tasks"
        | "/inbox" | "/inbox-send" | "/worker-start" | "/worker-done" | "/worker-list" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_control_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/skills" => {
            let topic = rest.trim();
            if topic.is_empty() {
                let names: Vec<&str> = crate::daemon::TUI_BUILTIN_SKILL_TOPICS
                    .iter()
                    .map(|(k, _)| *k)
                    .collect();
                app.push_chat_line(&format!(
                    "[skills] topics: {} (usage: /skills <topic>)",
                    names.join(", ")
                ));
            } else {
                let ws_root = std::env::current_dir().ok();
                match crate::daemon::resolve_tui_skill_topic(topic, ws_root.as_deref()) {
                    Ok((src, body)) => {
                        let clean = app.scrub_text(&format!("[skills:{src}] {topic}: {body}"));
                        app.push_chat_line(&clean);
                    }
                    Err(err) => app.push_chat_line(&format!("[skills] {err}")),
                }
            }
        }
        "/import-orca" => {
            let fallback_cwd = if workspace_root.is_none() {
                std::env::current_dir().ok()
            } else {
                None
            };
            let root = workspace_root.or(fallback_cwd.as_deref());
            match crate::daemon::preview_tui_orca_yaml(rest, root) {
                Ok(summary) => app.push_chat_line(&app.scrub_text(&summary)),
                Err(err) => app.push_chat_line(&app.scrub_text(&format!("[import-orca] {err}"))),
            }
        }
        "/plan-create" | "/plan-status" | "/plan-dep" => {
            if let Some(b) = bridge {
                if let Err(e) = b.dispatch_plan_slash(app, trimmed) {
                    app.push_chat_line(&format!("[srxd] {e}"));
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/plan-apply" => {
            if let Some(b) = bridge {
                match b.apply_active_proposal(app, None) {
                    Ok(srx_proto::PlanProposalApplyResponse::Applied { applied_count, .. }) => {
                        app.push_chat_line(&format!(
                            "[srxd] Applied proposal: {applied_count} entries."
                        ));
                    }
                    Ok(srx_proto::PlanProposalApplyResponse::Conflict { conflicts }) => {
                        app.push_chat_line(&format!(
                            "[srxd] Proposal conflict: {} entries.",
                            conflicts.len()
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[srxd] {e}")),
                }
            } else {
                app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
            }
        }
        "/plan-discard" => {
            if app.proposal_review.is_some() {
                app.discard_proposal_review();
                app.push_chat_line("[plan] Discarded active proposal.");
            } else {
                app.push_chat_line("[plan] No active proposal.");
            }
        }
        _ => match app.handle_slash_command(trimmed, ctx.clone()) {
            SlashCommandResult::SwarmDispatch(env) => {
                if let Some(b) = bridge {
                    if let Err(e) = b.dispatch_swarm_into(app, &env) {
                        app.push_chat_line(&format!("[srxd] {e}"));
                    }
                } else {
                    app.push_chat_line("[srxd] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::None => {}
            SlashCommandResult::Unknown => {
                if let Some(slug) = cmd.strip_prefix('/')
                    && crate::antigravity::is_valid_skill_slug(slug)
                    && let Some(tpl) = workspace_root
                        .and_then(|root| crate::antigravity::resolve_workspace_command(root, slug))
                        .or_else(|| {
                            app.discovered_commands
                                .iter()
                                .find(|c| c.slug == slug)
                                .cloned()
                        })
                {
                    let Some(b) = bridge else {
                        app.push_chat_line(&format!(
                            "[cmd] /{slug} requires a live daemon (connect with `--state-dir <path>`)."
                        ));
                        return TuiLoopAction::Continue;
                    };
                    if app.live_chat.is_some() {
                        app.push_chat_line(&format!(
                            "[cmd] Wait for the active turn to finish before running /{slug}."
                        ));
                        return TuiLoopAction::Continue;
                    }
                    let expanded = crate::antigravity::expand_command_template(&tpl.body, rest);
                    let prompt = app.scrub_text(&expanded);
                    if keep_oversize_prompt(app, text, &prompt) {
                        return TuiLoopAction::Continue;
                    }
                    if let Some(agent) = tpl.agent.as_deref() {
                        app.active_mode = DaemonBridge::normalize_tui_agent_mode(agent).to_owned();
                    }
                    app.push_chat_line(&format!("> {trimmed}"));
                    app.chat_scroll_to_bottom();
                    start_live_chat(app, b, workspace_root, &prompt);
                    return TuiLoopAction::Continue;
                }
                app.push_chat_line(
                    "[tui] Unknown command. Use /search, /open, /report, /mini, /context, /theme, /diff-scope.",
                );
            }
            SlashCommandResult::ToggledContext => {
                if app.context_overlay.visible {
                    refresh_context_overlay(app, bridge);
                }
            }
            SlashCommandResult::ClearedTranscript => {
                app.live_chat = None;
                if let Some(b) = bridge {
                    match b.create_chat_session(&srx_proto::ChatSessionCreateReq {
                        agent_mode: canonical_session_agent_mode(&app.active_mode),
                        repo_id: canonical_tui_repo_id(workspace_root),
                        ..srx_proto::ChatSessionCreateReq::default()
                    }) {
                        Ok(record) => apply_cleared_session(app, &record),
                        Err(e) => {
                            app.active_chat_session_id = None;
                            app.push_chat_line(&format!(
                                "[clear] failed to create new session: {e}"
                            ));
                        }
                    }
                } else {
                    app.active_chat_session_id = None;
                }
            }
            SlashCommandResult::OpenedDiff => {
                refresh_tui_diff_review(app, bridge, true);
            }
            SlashCommandResult::OpenedReport(_)
            | SlashCommandResult::ToggledMini(_)
            | SlashCommandResult::ThemeChanged(_)
            | SlashCommandResult::EnteredPlanMode
            | SlashCommandResult::EnteredFastMode
            | SlashCommandResult::TriggeredCompaction
            | SlashCommandResult::OpenedAgents
            | SlashCommandResult::AddedDir(_)
            | SlashCommandResult::ShowHelp => {}
            SlashCommandResult::OpenedPlugins(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if arg.as_deref().map(str::trim) == Some("slots") {
                        match b.list_plugin_slots() {
                            Ok(resp) => {
                                app.push_chat_line(&format!(
                                    "[plugin-slots] safe_mode={} count={}",
                                    resp.safe_mode,
                                    resp.slots.len()
                                ));
                                for slot in &resp.slots {
                                    if let Ok(lines) = crate::render::render_plugin_slot_lines(slot)
                                    {
                                        for line in lines {
                                            app.push_chat_line(&line);
                                        }
                                    }
                                }
                            }
                            Err(e) => app
                                .push_chat_line(&format!("[plugin-slots] {}", app.scrub_text(&e))),
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("explain "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.explain_plugin(id) {
                            Ok(exp) => {
                                let pid = app.scrub_text(&exp.plugin.plugin_id);
                                let dec = app.scrub_text(&exp.cedar_decision);
                                let pols = app.scrub_text(&exp.policy_ids.join(","));
                                app.push_chat_line(&format!(
                                    "[plugin] id={pid} state={} crl={} cedar={dec} policies=[{pols}]",
                                    exp.plugin.state.as_str(),
                                    exp.plugin.crl_state.as_cedar_str(),
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("enable "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.enable_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] enabled id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("disable "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.disable_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] disabled id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(rest) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("revoke "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let mut it = rest.splitn(2, char::is_whitespace);
                        let id = it.next().unwrap_or(rest);
                        let reason = it
                            .next()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("tui emergency revoke");
                        match b.revoke_plugin(id, reason, 1) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] revoked id={pid} state={} affected={}",
                                    resp.state.as_str(),
                                    resp.revoked_count
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else if let Some(rest_args) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("approve "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let mut parts = rest_args.split_whitespace();
                        let id = parts.next();
                        let digest = parts.next();
                        let repo_hex = parts.next();
                        let cap_sha_opt = parts.next();
                        let is_hex64 = |s: &str| {
                            s.len() == 64
                                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        };
                        let valid_digest = digest
                            .is_some_and(|d| d.starts_with("blake3:") || d.starts_with("sha256:"));
                        let valid_repo = repo_hex.is_some_and(is_hex64);
                        let valid_cap = cap_sha_opt
                            .is_none_or(|c| c.strip_prefix("sha256:").is_some_and(is_hex64));
                        if let (Some(id), Some(digest), Some(repo_hex)) = (id, digest, repo_hex)
                            && valid_digest
                            && valid_repo
                            && valid_cap
                            && parts.next().is_none()
                        {
                            let cap_sha = cap_sha_opt
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("sha256:{}", "00".repeat(32)));
                            let req = srx_proto::PluginApproveReq {
                                repo_root_hash_hex: repo_hex.to_owned(),
                                plugin_id: id.to_owned(),
                                bundle_cas_digest: digest.to_owned(),
                                capability_set_sha256: cap_sha,
                                signer_key_pin: None,
                                approval_surface: srx_proto::SurfaceKind::Tui,
                                approved_by: "operator".to_owned(),
                                principal_kind: "User".to_owned(),
                            };
                            match b.approve_plugin(&req) {
                                Ok(resp) => {
                                    let pid = app.scrub_text(&resp.plugin_id);
                                    app.push_chat_line(&format!(
                                        "[plugin] approved id={pid} state={}",
                                        resp.state.as_str()
                                    ));
                                }
                                Err(e) => {
                                    app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                                }
                            }
                        } else {
                            app.push_chat_line(
                                "[plugin] Usage: /plugin approve <id> <blake3:digest> <repo_hash_64hex> [sha256:<64hex>]",
                            );
                        }
                    } else if let Some(id) = arg
                        .as_deref()
                        .and_then(|s| s.strip_prefix("remove "))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match b.remove_plugin(id) {
                            Ok(resp) => {
                                let pid = app.scrub_text(&resp.plugin_id);
                                app.push_chat_line(&format!(
                                    "[plugin] removed id={pid} state={}",
                                    resp.state.as_str()
                                ));
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugin] {}", app.scrub_text(&e)))
                            }
                        }
                    } else {
                        match b.list_plugins() {
                            Ok(resp) => {
                                let filter =
                                    arg.as_deref().map(str::trim).filter(|s| !s.is_empty());
                                let matched: Vec<_> = resp
                                    .plugins
                                    .iter()
                                    .filter(|p| filter.is_none_or(|q| p.plugin_id.contains(q)))
                                    .collect();
                                app.push_chat_line(&format!(
                                    "[plugins] safe_mode={} count={}",
                                    resp.safe_mode,
                                    matched.len()
                                ));
                                for p in matched.into_iter().take(16) {
                                    let pid = app.scrub_text(&p.plugin_id);
                                    let spdx = app.scrub_text(&p.license_spdx);
                                    app.push_chat_line(&format!(
                                        "[plugin] {pid} state={} crl={} license={spdx}",
                                        p.state.as_str(),
                                        p.crl_state.as_cedar_str(),
                                    ));
                                }
                            }
                            Err(e) => {
                                app.push_chat_line(&format!("[plugins] {}", app.scrub_text(&e)))
                            }
                        }
                    }
                }
            }
            SlashCommandResult::MarketplaceCmd(arg) => {
                #[cfg(unix)]
                {
                    if let Some(b) = bridge {
                        match parse_marketplace_slash_arg(&arg) {
                            MarketplaceSlashAction::ListShards { tap } => {
                                let is_default_tap = tap
                                    .as_deref()
                                    .is_none_or(|t| t == srx_proto::HUB_DEFAULT_TAP_ID);
                                if is_default_tap {
                                    match b.list_marketplace_shards() {
                                        Ok(resp) => {
                                            app.push_chat_line(&format!(
                                                "[marketplace] tap=hub snapshot=v{} rev_epoch={} shards={}",
                                                resp.snapshot_version,
                                                resp.revocation_epoch,
                                                resp.shards.len()
                                            ));
                                            for shard in resp.shards.iter().take(16) {
                                                let sid = app.scrub_text(&shard.shard_id);
                                                let facet = app.scrub_text(&shard.facet);
                                                app.push_chat_line(&format!(
                                                    "[shard] {sid} facet={facet} page={} rows={}",
                                                    shard.page, shard.row_count
                                                ));
                                            }
                                        }
                                        Err(e) => app.push_chat_line(&format!(
                                            "[marketplace] {}",
                                            app.scrub_text(&e)
                                        )),
                                    }
                                } else {
                                    let req = srx_proto::MarketSearchReq {
                                        tap,
                                        limit: Some(1),
                                        ..srx_proto::MarketSearchReq::default()
                                    };
                                    match b.search_marketplace(&req) {
                                        Ok(resp) => {
                                            let resp_tap = app.scrub_text(&resp.tap);
                                            app.push_chat_line(&format!(
                                                "[marketplace] tap={resp_tap} snapshot=v{} rev_epoch={} shards={}",
                                                resp.snapshot_version,
                                                resp.revocation_epoch,
                                                resp.shards.len()
                                            ));
                                            for shard in resp.shards.iter().take(16) {
                                                let sid = app.scrub_text(&shard.shard_id);
                                                let facet = app.scrub_text(&shard.facet);
                                                app.push_chat_line(&format!(
                                                    "[shard] {sid} facet={facet} page={} rows={}",
                                                    shard.page, shard.row_count
                                                ));
                                            }
                                        }
                                        Err(e) => app.push_chat_line(&format!(
                                            "[marketplace] {}",
                                            app.scrub_text(&e)
                                        )),
                                    }
                                }
                            }
                            MarketplaceSlashAction::Search(req) => match b.search_marketplace(&req)
                            {
                                Ok(resp) => {
                                    let resp_tap = app.scrub_text(&resp.tap);
                                    let source = app.scrub_text(&resp.source);
                                    app.push_chat_line(&format!(
                                        "[marketplace] tap={resp_tap} source={source} snapshot=v{} rev_epoch={} matched={}",
                                        resp.snapshot_version,
                                        resp.revocation_epoch,
                                        resp.total_matched
                                    ));
                                    for row in resp.rows.iter().take(16) {
                                        let coord = app.scrub_text(&row.coordinate);
                                        let tier = app.scrub_text(&row.trust_tier);
                                        let status = app.scrub_text(&row.status);
                                        let summary = app.scrub_text(&row.summary);
                                        let tail = match row.install_command.as_deref() {
                                            Some(cmd) => app.scrub_text(cmd),
                                            None => "[install blocked]".to_owned(),
                                        };
                                        app.push_chat_line(&format!(
                                            "[market] {coord} [{tier}|{status}] {summary} — {tail}"
                                        ));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!(
                                    "[marketplace] {}",
                                    app.scrub_text(&e)
                                )),
                            },
                        }
                    } else {
                        app.push_chat_line(
                            "[marketplace] daemon bridge disconnected (run srxd or use srx hub search)",
                        );
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = arg;
                    app.push_chat_line(
                        "[marketplace] daemon bridge disconnected (run srxd or use srx hub search)",
                    );
                }
            }
            SlashCommandResult::SideQuestion(q) => {
                if let Some(b) = bridge {
                    let repo_id = canonical_tui_repo_id(workspace_root);
                    match b.send_chat_prompt_with_options(
                        app.active_chat_session_id.as_deref(),
                        &q,
                        srx_proto::InboxDeliveryMode::Steer,
                        true,
                        &app.effective_agent_mode(),
                        Some(app.active_model.as_str()),
                        repo_id.as_deref(),
                    ) {
                        Ok(resp) => app.btw_lines.push(resp.assistant_text),
                        Err(err) => app.btw_lines.push(format!("[btw error] {err}")),
                    }
                }
            }
            SlashCommandResult::OpenedSettings =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.settings_get() {
                        Ok(s) => app.push_chat_line(&format!(
                            "[settings] model={} thinking={} preset={} sandbox={} files={} internet={}",
                            s.active_model,
                            s.thinking_level,
                            s.preset,
                            s.sandbox_enabled,
                            s.non_workspace_file_access,
                            s.internet_access
                        )),
                        Err(e) => app.push_chat_line(&format!("[settings] {e}")),
                    }
                    if let Ok(Some(snap)) = b.host_discovery_status(false) {
                        let stage = snap.probe_stage;
                        let epoch = snap.discovery_epoch;
                        let count = snap.accounts.len();
                        let _ = app.apply_host_discovery_snapshot(snap);
                        app.push_chat_line(&format!(
                            "[config] host_discovery stage={stage:?} epoch={epoch} accounts={count}"
                        ));
                    }
                    if let Ok(Some(explain)) = b.config_explain(vec![
                        "path".to_owned(),
                        "git.user.name".to_owned(),
                        "proxy".to_owned(),
                    ]) {
                        let summary: Vec<String> = explain
                            .entries
                            .iter()
                            .map(|entry| {
                                format!(
                                    "{}={}",
                                    app.scrub_text(&entry.key),
                                    entry.source.as_label()
                                )
                            })
                            .collect();
                        if !summary.is_empty() {
                            app.push_chat_line(&format!(
                                "[config] sources: {}",
                                summary.join(", ")
                            ));
                        }
                    }
                }
            }
            SlashCommandResult::MorphLevelChanged(profile) => {
                if let Some(cfg_path) = resolve_user_surface_config_path()
                    && let Err(e) = write_user_surface_profile(&cfg_path, &profile)
                {
                    app.push_chat_line(&format!("[morph] failed to save config: {e}"));
                }
            }
            SlashCommandResult::DensityChanged(density) => {
                if let Some(cfg_path) = resolve_user_surface_config_path()
                    && let Err(e) = write_user_surface_density(&cfg_path, density)
                {
                    app.push_chat_line(&format!("[density] failed to save config: {e}"));
                }
            }
            SlashCommandResult::SettingsSetCmd(arg) => {
                let mut parts = arg.splitn(2, ' ');
                let (Some(key), Some(val)) = (parts.next(), parts.next().map(str::trim)) else {
                    app.push_chat_line(
                        "[settings] usage: /settings set <preset|sandbox|files|internet|model|thinking|thread_provider|thread_env|prompt_delivery|auto_checkpoint|pr_base|port|port_offset|hooks_blocked|device_approval|byo_quota|work_mode|browser_tab_muted> <value>",
                    );
                    return TuiLoopAction::Continue;
                };
                let mut req = srx_proto::AntigravitySettingsUpdateReq::default();
                let parse_bool = |name: &str, v: &str| {
                    v.parse::<bool>()
                        .map_err(|_| format!("[settings] {name} must be true or false."))
                };
                let parse_u16 = |name: &str, v: &str| {
                    v.parse::<u16>()
                        .map_err(|_| format!("[settings] {name} must be an integer."))
                };
                match key {
                    "preset" => req.preset = Some(val.to_owned()),
                    "sandbox" => match parse_bool("sandbox", val) {
                        Ok(b) => req.sandbox_enabled = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "files" => req.non_workspace_file_access = Some(val.to_owned()),
                    "internet" => req.internet_access = Some(val.to_owned()),
                    "model" => req.active_model = Some(val.to_owned()),
                    "thinking" => req.thinking_level = Some(val.to_owned()),
                    "thread_provider" => req.default_thread_provider = Some(val.to_owned()),
                    "thread_env" => req.default_thread_env_mode = Some(val.to_owned()),
                    "prompt_delivery" => req.default_prompt_delivery = Some(val.to_owned()),
                    "auto_checkpoint" => match parse_bool("auto_checkpoint", val) {
                        Ok(b) => req.auto_checkpoint_per_turn = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "pr_base" => req.default_pr_base_branch = Some(val.to_owned()),
                    "port" => match parse_u16("port", val) {
                        Ok(p) => req.control_plane_port = Some(p),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "port_offset" => match parse_u16("port_offset", val) {
                        Ok(p) => req.control_plane_port_offset = Some(p),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "hooks_blocked" => match parse_bool("hooks_blocked", val) {
                        Ok(b) => req.t3_untrusted_hooks_blocked = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "device_approval" => match parse_bool("device_approval", val) {
                        Ok(b) => req.require_approval_for_new_devices = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "byo_quota" => match parse_bool("byo_quota", val) {
                        Ok(b) => req.show_byo_quota_telemetry = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "notifications" => match parse_bool("notifications", val) {
                        Ok(b) => req.notifications_enabled = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "keep_awake" => match parse_bool("keep_awake", val) {
                        Ok(b) => req.keep_awake = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "agent_mode" => req.default_agent_mode = Some(val.to_owned()),
                    "compaction_buffer" => match val.parse::<u8>() {
                        Ok(pct) => req.compaction_buffer_pct = Some(pct),
                        Err(_) => {
                            app.push_chat_line(
                                "[settings] compaction_buffer must be an integer 5..=50.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    },
                    "theme" => req.theme_slug = Some(val.to_owned()),
                    "diff_mode" => req.diff_mode = Some(val.to_owned()),
                    "show_thinking" => match parse_bool("show_thinking", val) {
                        Ok(b) => req.show_thinking = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "keymap_mode" => req.keymap_mode = Some(val.to_owned()),
                    "two_phase_revert" => match parse_bool("two_phase_revert", val) {
                        Ok(b) => req.two_phase_revert = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "voice_safety_gate" => match parse_bool("voice_safety_gate", val) {
                        Ok(b) => req.voice_safety_gate = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "roam_start_app" => {
                        let norm = val.trim().to_ascii_lowercase();
                        if matches!(norm.as_str(), "home" | "coding" | "canvas" | "widgets") {
                            req.roam_start_app = Some(norm);
                        } else {
                            app.push_chat_line(
                                "[settings] roam_start_app must be home, coding, canvas, or widgets.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    }
                    "roam_chat_mode_default" => {
                        let norm = val.trim().to_ascii_lowercase();
                        if matches!(norm.as_str(), "auto" | "people" | "agent") {
                            req.roam_chat_mode_default = Some(norm);
                        } else {
                            app.push_chat_line(
                                "[settings] roam_chat_mode_default must be auto, people, or agent.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    }
                    "roam_transcript_detail_level" => match val.parse::<u8>() {
                        Ok(v) if (1..=4).contains(&v) => {
                            req.roam_transcript_detail_level = Some(v);
                        }
                        _ => {
                            app.push_chat_line(
                                "[settings] roam_transcript_detail_level must be 1..=4.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    },
                    "roam_text_zoom_pct" => match parse_u16("roam_text_zoom_pct", val) {
                        Ok(v) => req.roam_text_zoom_pct = Some(v.clamp(75, 175)),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "roam_show_all_things" => match parse_bool("roam_show_all_things", val) {
                        Ok(b) => req.roam_show_all_things = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "roam_place_inherit_default" => {
                        match parse_bool("roam_place_inherit_default", val) {
                            Ok(b) => req.roam_place_inherit_default = Some(b),
                            Err(msg) => {
                                app.push_chat_line(&msg);
                                return TuiLoopAction::Continue;
                            }
                        }
                    }
                    "roam_public_hosts" => {
                        let mut hosts = Vec::new();
                        for raw in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            match srx_policy::validate_public_host_entry(raw) {
                                Ok(h) => hosts.push(h),
                                Err(e) => {
                                    app.push_chat_line(&format!(
                                        "[settings] invalid roam_public_hosts entry: {e}"
                                    ));
                                    return TuiLoopAction::Continue;
                                }
                            }
                        }
                        req.roam_public_hosts = Some(hosts);
                    }
                    "roam_a2a_enabled" => match parse_bool("roam_a2a_enabled", val) {
                        Ok(b) => req.roam_a2a_enabled = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    "roam_canvas_follow_enabled" => {
                        match parse_bool("roam_canvas_follow_enabled", val) {
                            Ok(b) => req.roam_canvas_follow_enabled = Some(b),
                            Err(msg) => {
                                app.push_chat_line(&msg);
                                return TuiLoopAction::Continue;
                            }
                        }
                    }
                    "roam_widgets_sandbox_only" => {
                        match parse_bool("roam_widgets_sandbox_only", val) {
                            Ok(b) => req.roam_widgets_sandbox_only = Some(b),
                            Err(msg) => {
                                app.push_chat_line(&msg);
                                return TuiLoopAction::Continue;
                            }
                        }
                    }
                    "roam_backup_target" => {
                        let norm = val.trim().to_ascii_lowercase();
                        if matches!(norm.as_str(), "disabled" | "local_dir" | "relay_encrypted") {
                            req.roam_backup_target = Some(norm);
                        } else {
                            app.push_chat_line(
                                "[settings] roam_backup_target must be disabled, local_dir, or relay_encrypted.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    }
                    "roam_onboarding_completed" => {
                        match parse_bool("roam_onboarding_completed", val) {
                            Ok(b) => req.roam_onboarding_completed = Some(b),
                            Err(msg) => {
                                app.push_chat_line(&msg);
                                return TuiLoopAction::Continue;
                            }
                        }
                    }
                    "work_mode" => {
                        let norm = match val.trim().to_ascii_lowercase().as_str() {
                            "software_engineering" | "software-engineering" => {
                                Some("software_engineering")
                            }
                            "knowledge_work" | "knowledge-work" => Some("knowledge_work"),
                            _ => None,
                        };
                        if let Some(mode) = norm {
                            req.work_mode = Some(mode.to_owned());
                        } else {
                            app.push_chat_line(
                                "[settings] work_mode must be software_engineering or knowledge_work.",
                            );
                            return TuiLoopAction::Continue;
                        }
                    }
                    "browser_tab_muted" => match parse_bool("browser_tab_muted", val) {
                        Ok(b) => req.browser_tab_muted = Some(b),
                        Err(msg) => {
                            app.push_chat_line(&msg);
                            return TuiLoopAction::Continue;
                        }
                    },
                    other => {
                        app.push_chat_line(&format!("[settings] unknown key '{other}'."));
                        return TuiLoopAction::Continue;
                    }
                }
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.settings_update(&req) {
                        Ok(s) => {
                            app.settings_model.default_thread_provider =
                                s.default_thread_provider.clone();
                            app.settings_model.default_thread_env_mode =
                                s.default_thread_env_mode.clone();
                            app.settings_model.default_prompt_delivery =
                                s.default_prompt_delivery.clone();
                            app.settings_model.auto_checkpoint_per_turn =
                                s.auto_checkpoint_per_turn;
                            app.settings_model.default_pr_base_branch =
                                s.default_pr_base_branch.clone();
                            app.settings_model.control_plane_port = s.control_plane_port;
                            app.settings_model.control_plane_port_offset =
                                s.control_plane_port_offset;
                            app.settings_model.t3_untrusted_hooks_blocked =
                                s.t3_untrusted_hooks_blocked;
                            app.settings_model.require_approval_for_new_devices =
                                s.require_approval_for_new_devices;
                            app.settings_model.show_byo_quota_telemetry =
                                s.show_byo_quota_telemetry;
                            app.settings_model.roam_start_app = s.roam_start_app.clone();
                            app.settings_model.roam_chat_mode_default =
                                s.roam_chat_mode_default.clone();
                            app.settings_model.roam_transcript_detail_level =
                                s.roam_transcript_detail_level;
                            app.settings_model.roam_text_zoom_pct = s.roam_text_zoom_pct;
                            app.settings_model.roam_show_all_things = s.roam_show_all_things;
                            app.settings_model.roam_place_inherit_default =
                                s.roam_place_inherit_default;
                            app.settings_model.roam_public_hosts = s.roam_public_hosts.clone();
                            app.settings_model.roam_a2a_enabled = s.roam_a2a_enabled;
                            app.settings_model.roam_canvas_follow_enabled =
                                s.roam_canvas_follow_enabled;
                            app.settings_model.roam_widgets_sandbox_only =
                                s.roam_widgets_sandbox_only;
                            app.settings_model.roam_backup_target = s.roam_backup_target.clone();
                            app.settings_model.roam_onboarding_completed =
                                s.roam_onboarding_completed;
                            app.settings_model.work_mode = s.work_mode.clone();
                            app.settings_model.browser_tab_muted = s.browser_tab_muted;
                            app.push_chat_line(&format!(
                                "[settings] saved model={} thinking={} preset={} sandbox={} provider={} env={} delivery={} work_mode={} muted={}",
                                s.active_model,
                                s.thinking_level,
                                s.preset,
                                s.sandbox_enabled,
                                s.default_thread_provider,
                                s.default_thread_env_mode,
                                s.default_prompt_delivery,
                                s.work_mode,
                                s.browser_tab_muted
                            ));
                        }
                        Err(e) => app.push_chat_line(&format!("[settings] {e}")),
                    }
                } else {
                    app.push_chat_line("[settings] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::AttachCmd(arg) => {
                // `/attach <file>` inserts the workspace file reference the way
                // the `@` typeahead does; srxd drops ChatPromptReq attachments.
                let path = arg.trim();
                if path.is_empty() {
                    app.push_chat_line(
                        "[attach] Use /attach <file> to add a workspace file to your message.",
                    );
                } else {
                    let root = workspace_root
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    match crate::antigravity::workspace_attachment_reference(&root, path) {
                        Ok(reference) => {
                            app.composer.buffer = format!("{reference} ");
                            app.composer.slash_popup_open = false;
                            app.push_chat_line(&format!(
                                "[attach] Added {path} to your message. The agent reads it from the workspace."
                            ));
                        }
                        Err(msg) => {
                            // Keep the user text so they can fix the path and retry.
                            app.composer.buffer = format!("/attach {path}");
                            app.push_chat_line(&format!("[attach] {msg}"));
                        }
                    }
                }
            }
            SlashCommandResult::RequestedExit => {
                return TuiLoopAction::Quit;
            }
            SlashCommandResult::UsageCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.usage_summary() {
                        Ok(u) => {
                            let line = format!(
                                "[usage] model={} tokens={}/{} sessions={} schedules={} breaker={}",
                                u.active_model,
                                u.prompt_tokens,
                                u.completion_tokens,
                                u.active_sessions,
                                u.active_schedules,
                                u.circuit_breaker_state
                            );
                            app.usage = Some(u);
                            app.push_chat_line(&line);
                        }
                        Err(e) => app.push_chat_line(&format!("[usage] {e}")),
                    }
                } else {
                    app.push_chat_line("[usage] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::BlobsCmd(arg) => {
                dispatch_blobs_command(app, &arg, bridge);
            }
            SlashCommandResult::QuotaCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    match b.quota_summary() {
                        Ok(q) => {
                            app.observe_quota_pool(q.clone(), None);
                            app.push_chat_line(&format!(
                                "[quota] rev={} active={}/{} quarantined={} draining={}",
                                q.quota_revision,
                                q.active_provider.as_deref().unwrap_or("none"),
                                q.active_account_fp.as_deref().unwrap_or("none"),
                                q.quarantined_accounts,
                                q.draining_accounts
                            ));
                            let sys_now_ns = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .ok()
                                .and_then(|d| i64::try_from(d.as_nanos()).ok())
                                .unwrap_or(0);
                            let latest_updated_ns =
                                q.windows.iter().map(|w| w.updated_ns).max().unwrap_or(0);
                            let now_ns = sys_now_ns.max(latest_updated_ns);
                            for w in q.windows {
                                let prov = match w.source.as_str() {
                                    "official_header" => "Measured",
                                    "local_ledger" => "Estimated",
                                    "reconciled" => "Reconciled",
                                    _ => "Estimated",
                                };
                                let reset_suffix = if srx_proto::is_quota_window_expired(&w, now_ns)
                                {
                                    " reset=elapsed".to_owned()
                                } else {
                                    w.reset_at_ns
                                        .and_then(|t| format_quota_eta(t, now_ns))
                                        .map(|eta| format!(" resets_in={eta}"))
                                        .unwrap_or_default()
                                };
                                app.push_chat_line(&format!(
                                    "[quota] {}/{} {} rem_tok={:?} rem_req={:?} {} age={}ms{reset_suffix}",
                                    w.provider,
                                    w.handle_label,
                                    w.window_kind,
                                    w.remaining_tokens,
                                    w.remaining_requests,
                                    prov,
                                    w.staleness_ms
                                ));
                            }
                        }
                        Err(e) => app.push_chat_line(&format!("[quota] {e}")),
                    }
                } else {
                    app.push_chat_line("[quota] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::AccountsCmd(arg) =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let parts: Vec<&str> = arg.split_whitespace().collect();
                    if parts.is_empty() {
                        match b.quota_and_pool() {
                            Ok((q, p)) => {
                                app.observe_quota_pool(q.clone(), Some(p.clone()));
                                let sys_now_ns = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .ok()
                                    .and_then(|d| i64::try_from(d.as_nanos()).ok())
                                    .unwrap_or(0);
                                let latest_updated_ns = p
                                    .accounts
                                    .iter()
                                    .map(|a| a.updated_ns)
                                    .chain(q.windows.iter().map(|w| w.updated_ns))
                                    .max()
                                    .unwrap_or(0);
                                let now_ns = sys_now_ns.max(latest_updated_ns);
                                app.push_chat_line(&format!(
                                    "[accounts] rev={} count={}",
                                    p.quota_revision,
                                    p.accounts.len()
                                ));
                                if let Some(msg) = format_pool_exhaustion_line(&p, Some(&q), now_ns)
                                {
                                    app.push_chat_line(&format!("[accounts] EXHAUSTED: {msg}"));
                                }
                                for a in p.accounts {
                                    let reason_suffix = a
                                        .reason_code
                                        .as_deref()
                                        .filter(|r| !r.is_empty())
                                        .map(|r| format!(" reason={r}"))
                                        .unwrap_or_default();
                                    let cd_suffix = a
                                        .cooldown_until_ns
                                        .and_then(|cd| format_quota_eta(cd, now_ns))
                                        .map(|eta| format!(" cooldown={eta}"))
                                        .unwrap_or_default();
                                    let eff_status =
                                        srx_proto::effective_pool_account_status(&a, now_ns);
                                    app.push_chat_line(&format!(
                                        "[accounts] {} / {} ({}) ring={} status={} draining={} faults={}/3{reason_suffix}{cd_suffix}",
                                        a.provider,
                                        a.handle_label,
                                        a.account_fp,
                                        a.trust_ring,
                                        eff_status,
                                        a.draining,
                                        a.consecutive_faults
                                    ));
                                }
                                for ov in &p.session_overrides {
                                    app.push_chat_line(&format!(
                                        "[accounts] override session={} provider={} account={} scope={}",
                                        ov.session_id, ov.provider, ov.account_fp, ov.scope
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[accounts] {e}")),
                        }
                    } else if parts.len() >= 3 {
                        match parse_tui_pool_action_args(
                            &parts,
                            app.active_chat_session_id.as_deref(),
                        ) {
                            Ok(req) => match b.pool_action(&req) {
                                Ok(r) => {
                                    app.push_chat_line(&format!(
                                        "[accounts] ok={} {} {} rev={} ({})",
                                        r.ok, r.action, r.account_fp, r.quota_revision, r.detail
                                    ));
                                    if let Ok((q, p)) = b.quota_and_pool() {
                                        app.observe_quota_pool(q, Some(p));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[accounts] {e}")),
                            },
                            Err(msg) => app.push_chat_line(&format!("[accounts] {msg}")),
                        }
                    } else {
                        app.push_chat_line(
                            "[accounts] Usage: /accounts | /accounts <reset|drain|undrain|switch|unpin|ring> <provider> <account_fp> [ring | default|pin_thread|next_turn] [session_id]",
                        );
                    }
                } else {
                    app.push_chat_line("[accounts] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ThreadCmd(arg) => {
                let trimmed = arg.trim();
                if let Some(pf) = trimmed
                    .strip_prefix("filter ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pf = pf.to_ascii_lowercase();
                    app.thread_provider_filter = pf.clone();
                    let matches: Vec<String> = app
                        .threads
                        .iter()
                        .filter(|t| pf == "all" || t.provider == pf)
                        .take(12)
                        .map(|t| {
                            format!(
                                "  {} [{}/{}] t={} q={} {}",
                                t.id, t.provider, t.model, t.turn_count, t.queued_count, t.title
                            )
                        })
                        .collect();
                    app.push_chat_line(&format!(
                        "[thread] filter={pf} ({} matching)",
                        matches.len()
                    ));
                    for line in matches {
                        app.push_chat_line(&line);
                    }
                } else if let Some(query) = trimmed
                    .strip_prefix("use ")
                    .or_else(|| trimmed.strip_prefix("select "))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    select_thread_by_query(app, query);
                } else {
                    #[cfg(unix)]
                    if let Some(b) = bridge {
                        if let Some(title) = trimmed
                            .strip_prefix("new ")
                            .or_else(|| trimmed.strip_prefix("create "))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            match b.thread_create(&srx_proto::ThreadCreateReq {
                                title: title.to_owned(),
                                provider: app.settings_model.default_thread_provider.clone(),
                                model: "default".to_owned(),
                                env_mode: if app.settings_model.default_thread_env_mode == "local" {
                                    srx_proto::ThreadEnvMode::Local
                                } else {
                                    srx_proto::ThreadEnvMode::Worktree
                                },
                                worktree_id: None,
                                branch: None,
                            }) {
                                Ok(t) => {
                                    app.active_thread_id = Some(t.id.clone());
                                    app.push_chat_line(&format!(
                                        "[thread] created {} [{}/{}] {}",
                                        t.id, t.provider, t.model, t.title
                                    ));
                                    app.threads.push(t);
                                }
                                Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                            }
                        } else if let Some((mode, prompt)) = trimmed
                            .strip_prefix("steer ")
                            .map(|p| (srx_proto::ThreadQueueMode::Steer, p.trim()))
                            .or_else(|| {
                                trimmed
                                    .strip_prefix("queue ")
                                    .map(|p| (srx_proto::ThreadQueueMode::Queue, p.trim()))
                            })
                            .or_else(|| {
                                trimmed.strip_prefix("send ").map(|p| {
                                    let mode =
                                        if app.settings_model.default_prompt_delivery == "queue" {
                                            srx_proto::ThreadQueueMode::Queue
                                        } else {
                                            srx_proto::ThreadQueueMode::Steer
                                        };
                                    (mode, p.trim())
                                })
                            })
                            .filter(|(_, p)| !p.is_empty())
                        {
                            if let Some(tid) = app.active_thread_id.clone() {
                                match b.thread_queue_push(&srx_proto::ThreadQueuePushReq {
                                    thread_id: tid,
                                    mode,
                                    prompt: prompt.to_owned(),
                                }) {
                                    Ok(item) => app.push_chat_line(&format!(
                                        "[thread] queued {} ({}) on {}",
                                        item.id,
                                        item.mode.as_str(),
                                        item.thread_id
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] no active thread selected");
                            }
                        } else if trimmed == "settle" || trimmed.starts_with("settle ") {
                            let target = trimmed
                                .strip_prefix("settle ")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .or_else(|| app.active_thread_id.clone());
                            if let Some(tid) = target {
                                match b.thread_settle(&srx_proto::ThreadSettleReq {
                                    thread_id: tid.clone(),
                                }) {
                                    Ok(rec) => {
                                        if let Some(slot) =
                                            app.threads.iter_mut().find(|t| t.id == rec.id)
                                        {
                                            slot.status = srx_proto::ThreadStatus::Settled;
                                        }
                                        app.push_chat_line(&format!("[thread] settled {}", rec.id));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] usage: /thread settle <id>");
                            }
                        } else if trimmed == "unsettle" || trimmed.starts_with("unsettle ") {
                            let target = trimmed
                                .strip_prefix("unsettle ")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .or_else(|| app.active_thread_id.clone());
                            if let Some(tid) = target {
                                match b.thread_unsettle(&srx_proto::ThreadUnsettleReq {
                                    thread_id: tid.clone(),
                                }) {
                                    Ok(rec) => {
                                        if let Some(slot) =
                                            app.threads.iter_mut().find(|t| t.id == rec.id)
                                        {
                                            slot.status = srx_proto::ThreadStatus::Active;
                                        }
                                        app.push_chat_line(&format!(
                                            "[thread] unsettled {}",
                                            rec.id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] usage: /thread unsettle <id>");
                            }
                        } else if trimmed == "archive" || trimmed.starts_with("archive ") {
                            let target = trimmed
                                .strip_prefix("archive ")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .or_else(|| app.active_thread_id.clone());
                            if let Some(tid) = target {
                                match b.thread_archive(&srx_proto::ThreadArchiveReq {
                                    thread_id: tid.clone(),
                                }) {
                                    Ok(rec) => {
                                        if let Some(slot) =
                                            app.threads.iter_mut().find(|t| t.id == rec.id)
                                        {
                                            slot.status = srx_proto::ThreadStatus::Archived;
                                        }
                                        app.push_chat_line(&format!(
                                            "[thread] archived {}",
                                            rec.id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                                }
                            } else {
                                app.push_chat_line("[thread] usage: /thread archive <id>");
                            }
                        } else {
                            match b.thread_list() {
                                Ok(list) => {
                                    app.threads = list;
                                    if app.active_thread_id.is_none() {
                                        app.active_thread_id =
                                            app.threads.first().map(|t| t.id.clone());
                                    }
                                    app.push_chat_line(&format!(
                                        "[thread] {} thread(s) loaded",
                                        app.threads.len()
                                    ));
                                    let summary_lines: Vec<String> = app
                                        .threads
                                        .iter()
                                        .take(8)
                                        .map(|t| {
                                            format!(
                                                "  {} [{}/{}] t={} q={} {}",
                                                t.id,
                                                t.provider,
                                                t.model,
                                                t.turn_count,
                                                t.queued_count,
                                                t.title
                                            )
                                        })
                                        .collect();
                                    for line in summary_lines {
                                        app.push_chat_line(&line);
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[thread] {e}")),
                            }
                        }
                    } else {
                        app.push_chat_line("[thread] Standalone mode (no --state-dir configured).");
                    }
                }
            }
            SlashCommandResult::ModelCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(provider), Some(tid)) =
                        (parts.next(), app.active_thread_id.clone())
                    {
                        let model = parts.next().unwrap_or("default");
                        match b.thread_switch_model(&srx_proto::ThreadSwitchModelReq {
                            thread_id: tid,
                            provider: provider.to_owned(),
                            model: model.to_owned(),
                            reason: Some("tui /model".to_owned()),
                        }) {
                            Ok(t) => {
                                sync_thread_model_local(app, &t);
                                app.push_chat_line(&format!(
                                    "[model] {} -> {}/{}",
                                    t.id, t.provider, t.model
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[model] {e}")),
                        }
                    } else {
                        app.push_chat_line("[model] usage: /model <provider> [model]");
                    }
                } else {
                    app.push_chat_line("[model] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::FrontierCmd(line) => {
                #[cfg(not(unix))]
                {
                    let _ = line;
                    app.push_chat_line(
                        "[frontier] Standalone mode (no --state-dir configured). Use `srx frontier`.",
                    );
                }
                #[cfg(unix)]
                if let Some(b) = bridge {
                    fn parse_hex16(raw: &str) -> Result<[u8; 16], String> {
                        let t = raw.trim();
                        if t.len() != 32
                            || t.chars()
                                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
                        {
                            return Err("expected 32 hex chars for 16-byte id".to_owned());
                        }
                        let mut out = [0u8; 16];
                        for (i, chunk) in t.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                            let s = std::str::from_utf8(chunk)
                                .map_err(|_| "id must be ASCII hex".to_owned())?;
                            out[i] = u8::from_str_radix(s, 16)
                                .map_err(|_| format!("invalid hex '{s}'"))?;
                        }
                        Ok(out)
                    }
                    let mut parts = line.split_whitespace();
                    let sub = parts.next().unwrap_or("");
                    let out = match (sub, parts.next()) {
                        ("/replay", Some("inspect")) => match parts.next().map(parse_hex16) {
                            Some(Ok(sid)) => b
                                .frontier_call_json(
                                    srx_proto::rpc_kind::CMD_REPLAY_TAPE_INSPECT,
                                    &serde_json::json!({ "session_id": sid, "limit": 50 }),
                                )
                                .map(|v| {
                                    format!(
                                        "[frontier] turns={}",
                                        v["turns"].as_array().map_or(0, Vec::len)
                                    )
                                }),
                            Some(Err(e)) => Err(e),
                            None => Err("usage: /replay inspect <session_hex16>".to_owned()),
                        },
                        ("/outbox", Some("list")) => match parts.next().map(parse_hex16) {
                            Some(Ok(bid)) => {
                                let state = match parts.next() {
                                    Some(raw) => match srx_proto::ShadowOutboxState::parse_str(raw) {
                                        Some(st) => Ok(Some(st)),
                                        None => Err(format!("invalid outbox state '{raw}'")),
                                    },
                                    None => Ok(None),
                                };
                                state.and_then(|st| {
                                    b.frontier_call_json(
                                        srx_proto::rpc_kind::CMD_OUTBOX_LIST,
                                        &serde_json::json!({
                                            "branch_id": bid,
                                            "state": st,
                                            "limit": 50
                                        }),
                                    )
                                    .map(|v| {
                                        format!(
                                            "[frontier] entries={}",
                                            v["entries"].as_array().map_or(0, Vec::len)
                                        )
                                    })
                                })
                            }
                            Some(Err(e)) => Err(e),
                            None => {
                                Err("usage: /outbox list <branch_hex16> [state]".to_owned())
                            }
                        },
                        ("/outbox", Some("discard")) => match (parts.next(), parts.next()) {
                            (Some(s), Some(k)) => parse_hex16(s).and_then(|sid| {
                                parse_hex16(k).and_then(|kid| {
                                    let ts = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_nanos() as i64)
                                        .unwrap_or(0);
                                    b.frontier_call_json(
                                        srx_proto::rpc_kind::CMD_OUTBOX_DISCARD,
                                        &serde_json::json!({
                                            "session_id": sid,
                                            "keep_branch_id": kid,
                                            "now_ns": ts
                                        }),
                                    )
                                    .map(|v| {
                                        format!(
                                            "[frontier] discarded={}",
                                            v["discarded_count"].as_u64().unwrap_or(0)
                                        )
                                    })
                                })
                            }),
                            _ => Err(
                                "usage: /outbox discard <session_hex16> <keep_branch_hex16>"
                                    .to_owned(),
                            ),
                        },
                        ("/rules", Some("list")) => {
                            let state = match parts.next() {
                                Some(raw) => match srx_proto::LocalRuleState::parse_str(raw) {
                                    Some(st) => Ok(Some(st)),
                                    None => Err(format!("invalid rule state '{raw}'")),
                                },
                                None => Ok(None),
                            };
                            state.and_then(|st| {
                                b.frontier_call_json(
                                    srx_proto::rpc_kind::CMD_RULE_LIST,
                                    &serde_json::json!({ "state": st }),
                                )
                                .map(|v| {
                                    format!(
                                        "[frontier] rules={}",
                                        v["rules"].as_array().map_or(0, Vec::len)
                                    )
                                })
                            })
                        }
                        ("/rules", Some("inspect")) => match parts.next() {
                            Some(id) => b
                                .frontier_call_json(
                                    srx_proto::rpc_kind::CMD_RULE_INSPECT,
                                    &serde_json::json!({ "rule_id": id }),
                                )
                                .map(|v| {
                                    format!(
                                        "[frontier] {id}: {}",
                                        v["rule"]["state"].as_str().unwrap_or("unknown")
                                    )
                                }),
                            None => Err("usage: /rules inspect <rule_id>".to_owned()),
                        },
                        ("/rules", Some("promote")) => {
                            let parse_hex32 = |raw: &str| -> Result<[u8; 32], String> {
                                let trimmed = raw.trim();
                                if trimmed.len() != 64
                                    || trimmed
                                        .chars()
                                        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
                                {
                                    return Err("expected 64-hex digest".to_owned());
                                }
                                let mut out = [0u8; 32];
                                for (i, chunk) in
                                    trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate()
                                {
                                    let pair = std::str::from_utf8(chunk)
                                        .map_err(|_| "digest must be ASCII hex".to_owned())?;
                                    out[i] = u8::from_str_radix(pair, 16)
                                        .map_err(|_| format!("invalid hex byte '{pair}'"))?;
                                }
                                Ok(out)
                            };
                            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                                (Some(id), Some(detector_id), Some(clean_hex), Some(planted_hex)) => {
                                    match (parse_hex32(clean_hex), parse_hex32(planted_hex)) {
                                        (Ok(clean_digest), Ok(planted_digest)) => b
                                            .frontier_call_json(
                                                srx_proto::rpc_kind::CMD_RULE_PROMOTE,
                                                &serde_json::json!({
                                                    "rule_id": id,
                                                    "clean_control_ok": true,
                                                    "planted_positive_ok": true,
                                                    "liveness_receipt": {
                                                        "detector_id": detector_id,
                                                        "clean_control_digest": clean_digest,
                                                        "planted_positive_digest": planted_digest,
                                                        "clean_control_ok": true,
                                                        "planted_positive_ok": true,
                                                        "bucket_deterministic": true
                                                    },
                                                    "now_ns": serde_json::Value::Null
                                                }),
                                            )
                                            .map(|v| {
                                                format!(
                                                    "[frontier] {id}: {}",
                                                    v["rule"]["state"].as_str().unwrap_or("unknown")
                                                )
                                            }),
                                        (Err(e), _) | (_, Err(e)) => Err(e),
                                    }
                                }
                                _ => Err(
                                    "usage: /rules promote <rule_id> <detector_id> <clean_digest_hex64> <planted_digest_hex64>"
                                        .to_owned(),
                                ),
                            }
                        }
                        ("/rules", Some("quarantine")) => match parts.next() {
                            Some(id) => b
                                .frontier_call_json(
                                    srx_proto::rpc_kind::CMD_RULE_QUARANTINE,
                                    &serde_json::json!({
                                        "rule_id": id,
                                        "now_ns": serde_json::Value::Null
                                    }),
                                )
                                .map(|v| {
                                    format!(
                                        "[frontier] {id}: {}",
                                        v["rule"]["state"].as_str().unwrap_or("unknown")
                                    )
                                }),
                            None => Err("usage: /rules quarantine <rule_id>".to_owned()),
                        },
                        _ => Err(
                            "usage: /replay inspect <hex16> | /outbox list|discard ... | /rules list|inspect|promote|quarantine ..."
                                .to_owned(),
                        ),
                    };
                    match out {
                        Ok(msg) => app.push_chat_line(&app.scrub_text(&msg)),
                        Err(e) => app.push_chat_line(&app.scrub_text(&format!("[frontier] {e}"))),
                    }
                } else {
                    app.push_chat_line(
                        "[frontier] Standalone mode (no --state-dir configured). Use `srx frontier`.",
                    );
                }
            }
            SlashCommandResult::RoamCmd(line) => {
                let mut roam_parts = line.split_whitespace();
                let roam_sub = roam_parts.next().unwrap_or("");
                if roam_sub == "/roam" {
                    let arg = roam_parts.next().unwrap_or("");
                    let tab = crate::app::RoamOverlayTab::from_arg(arg).unwrap_or_default();
                    #[cfg(unix)]
                    if let Some(b) = bridge {
                        hydrate_tui_roam_from_bridge(app, b);
                    }
                    app.overlay = crate::app::TuiOverlay::Roam(tab);
                    app.push_chat_line(&format!(
                        "[roam] opened {} overlay (Tab/Left/Right switch, Esc close)",
                        tab.label()
                    ));
                    return TuiLoopAction::Continue;
                }
                #[cfg(not(unix))]
                {
                    let _ = line;
                    app.push_chat_line(
                        "[roam] Standalone mode (no --state-dir configured). Use `srx roam` CLI.",
                    );
                }
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = line.split_whitespace();
                    let sub = parts.next().unwrap_or("");
                    match sub {
                        "/plugins" => match parts.next() {
                            Some("on") => {
                                if let Some(name) = parts.next() {
                                    match b.roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                                        name: name.to_owned(),
                                        enabled: true,
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] plugin {} enabled={}",
                                            resp.name, resp.enabled
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /plugins on <name>");
                                }
                            }
                            Some("off") => {
                                if let Some(name) = parts.next() {
                                    match b.roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                                        name: name.to_owned(),
                                        enabled: false,
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] plugin {} enabled={}",
                                            resp.name, resp.enabled
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /plugins off <name>");
                                }
                            }
                            Some("info") => {
                                if let Some(name) = parts.next() {
                                    match b.roam_plugin_list() {
                                        Ok(resp) => {
                                            if let Some(p) = resp
                                                .plugins
                                                .iter()
                                                .find(|r| {
                                                    r.name == name
                                                        && r.verdict
                                                            != srx_proto::RoamPluginVerdict::Shadowed
                                                })
                                                .or_else(|| {
                                                    resp.plugins.iter().find(|r| r.name == name)
                                                })
                                            {
                                                app.push_chat_line(&format!(
                                                    "[roam] {} [{:?} · {:?}] requires=[{}]",
                                                    p.name,
                                                    p.source,
                                                    p.verdict,
                                                    p.requires.join(", ")
                                                ));
                                                if let Some(reason) = p.reason.as_deref() {
                                                    app.push_chat_line(&format!(
                                                        "  reason: {reason}"
                                                    ));
                                                }
                                                for w in &p.warnings {
                                                    app.push_chat_line(&format!("  warning: {w}"));
                                                }
                                            } else {
                                                app.push_chat_line(&format!(
                                                    "[roam] plugin '{name}' not found"
                                                ));
                                            }
                                        }
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /plugins info <name>");
                                }
                            }
                            None | Some("list") => match b.roam_plugin_list() {
                                Ok(resp) => {
                                    app.roam.plugins = resp.plugins.clone();
                                    app.overlay = crate::app::TuiOverlay::Roam(
                                        crate::app::RoamOverlayTab::Plugins,
                                    );
                                    app.push_chat_line(&format!(
                                        "[roam] plugins: active={} off={} shadowed={} refused={} total={}",
                                        resp.active_count,
                                        resp.off_count,
                                        resp.shadowed_count,
                                        resp.refused_count,
                                        resp.plugins.len()
                                    ));
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some("apply") => match b.roam_plugin_apply() {
                                Ok(resp) => app.push_chat_line(&format!(
                                    "[roam] plugins reloaded: active={} off={} shadowed={} refused={}",
                                    resp.active_count,
                                    resp.off_count,
                                    resp.shadowed_count,
                                    resp.refused_count
                                )),
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some(_) => app.push_chat_line(
                                "[roam] usage: /plugins [list|info <name>|on <name>|off <name>|apply]",
                            ),
                        },
                        "/docs" => {
                            let rest = parts.collect::<Vec<_>>().join(" ");
                            let (doc, outline, section) = parse_roam_docs_args(&rest);
                            match b.roam_docs_read(&srx_proto::RoamDocsReq {
                                doc,
                                outline,
                                section,
                            }) {
                                Ok(resp) => {
                                    app.roam.docs = Some(resp.clone());
                                    app.overlay = crate::app::TuiOverlay::Roam(
                                        crate::app::RoamOverlayTab::Docs,
                                    );
                                    app.push_chat_line(&format!(
                                        "[roam] docs={} headings={} body_bytes={}",
                                        resp.docs.len(),
                                        resp.headings.len(),
                                        resp.body.len()
                                    ));
                                    if outline {
                                        for h in resp.headings.iter().take(12) {
                                            app.push_chat_line(&format!("  {h}"));
                                        }
                                    } else if !resp.body.is_empty() {
                                        let preview: String =
                                            resp.body.chars().take(240).collect();
                                        for ln in preview.lines().take(6) {
                                            app.push_chat_line(&format!("  {ln}"));
                                        }
                                    } else {
                                        for d in resp.docs.iter().take(12) {
                                            app.push_chat_line(&format!(
                                                "  {} — {} ({})",
                                                d.id, d.title, d.state
                                            ));
                                        }
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            }
                        }
                        "/apply" => match b.roam_plugin_apply() {
                            Ok(resp) => app.push_chat_line(&format!(
                                "[roam] apply reloaded={} active={} off={} shadowed={} refused={}",
                                resp.reloaded,
                                resp.active_count,
                                resp.off_count,
                                resp.shadowed_count,
                                resp.refused_count
                            )),
                            Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                        },
                        "/place" => match parts.next() {
                            Some("create") => {
                                let rest = parts.collect::<Vec<_>>().join(" ");
                                if let Some((title, parent, isolated)) =
                                    parse_roam_place_create_args(&rest)
                                {
                                    let slug: String = title
                                        .to_ascii_lowercase()
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .collect();
                                    let place_id = format!(
                                        "place-{}",
                                        if slug.is_empty() { "item" } else { &slug }
                                    );
                                    match b.roam_place_upsert(&srx_proto::RoamPlaceDto {
                                        place_id,
                                        parent_id: Some(parent),
                                        kind: srx_proto::RoamPlaceKind::Project,
                                        title,
                                        private_flag: false,
                                        inherit_things: !isolated,
                                        pinned: false,
                                        archived: false,
                                        updated_ns: 0,
                                    }) {
                                        Ok(p) => app.push_chat_line(&format!(
                                            "[roam] created place {} ({}, inherit={})",
                                            p.place_id, p.title, p.inherit_things
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /place create <title> [parent] [isolated]",
                                    );
                                }
                            }
                            Some("move") => {
                                let rest = parts.collect::<Vec<_>>().join(" ");
                                if let Some((pid, target, dry_run)) =
                                    parse_roam_place_move_args(&rest)
                                {
                                    match b.roam_place_move(&srx_proto::RoamPlaceMoveReq {
                                        place_id: pid,
                                        target_parent_id: target,
                                        dry_run,
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] place {} moved={} subtree={} lost_things={}",
                                            resp.place_id,
                                            resp.moved,
                                            resp.subtree_size,
                                            resp.lost_inherited_things.len()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /place move <id> <target> [dry-run]",
                                    );
                                }
                            }
                            Some(act @ ("archive" | "restore")) => {
                                if let Some(pid) = parts.next() {
                                    match b.roam_place_archive(&srx_proto::RoamPlaceArchiveReq {
                                        place_id: pid.to_owned(),
                                        restore: act == "restore",
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] place {} archived={} affected={}",
                                            resp.place_id, resp.archived, resp.affected_places
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /place archive|restore <id>");
                                }
                            }
                            None | Some("list") => match b.roam_place_list(&srx_proto::RoamPlaceListReq {
                                include_archived: true,
                                include_config_things: true,
                                limit: 100,
                            }) {
                                Ok(resp) => {
                                    if !resp.places.is_empty() {
                                        app.roam.workspace.places = resp.places.clone();
                                    }
                                    app.roam.workspace.things = resp.things.clone();
                                    app.overlay = crate::app::TuiOverlay::Roam(
                                        crate::app::RoamOverlayTab::Places,
                                    );
                                    app.push_chat_line(&format!(
                                        "[roam] places={} things={}",
                                        resp.places.len(),
                                        resp.things.len()
                                    ));
                                    for p in resp.places.iter().take(12) {
                                        let mark = if p.archived { " [archived]" } else { "" };
                                        app.push_chat_line(&format!(
                                            "  {} — {}{mark}",
                                            p.place_id, p.title
                                        ));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some(_) => app.push_chat_line(
                                "[roam] usage: /place [list|create <title> [parent] [isolated]|move <id> <target> [dry-run]|archive <id>|restore <id>]",
                            ),
                        },
                        "/roles" => match parts.next() {
                            Some("set") => {
                                if let (Some(pid), Some(principal), Some(role_str)) =
                                    (parts.next(), parts.next(), parts.next())
                                {
                                    let role = match role_str.to_ascii_lowercase().as_str() {
                                        "none" => Some(srx_proto::RoamRole::None),
                                        "viewer" => Some(srx_proto::RoamRole::Viewer),
                                        "participant" => Some(srx_proto::RoamRole::Participant),
                                        "editor" => Some(srx_proto::RoamRole::Editor),
                                        "admin" => Some(srx_proto::RoamRole::Admin),
                                        _ => None,
                                    };
                                    let receipt = parts.next().map(str::to_owned);
                                    if let Some(role) = role {
                                        match b.roam_role_set(&srx_proto::RoamRoleSetReq {
                                            place_id: pid.to_owned(),
                                            principal_id: principal.to_owned(),
                                            principal_kind: "person".to_owned(),
                                            role,
                                            approval_receipt_id: receipt,
                                            is_tv_kiosk: false,
                                            ..srx_proto::RoamRoleSetReq::default()
                                        }) {
                                            Ok(resp) => app.push_chat_line(&format!(
                                                "[roam] role {} on {} = {:?}",
                                                resp.principal_id, resp.place_id, resp.role
                                            )),
                                            Err(e) => {
                                                app.push_chat_line(&format!("[roam] error: {e}"))
                                            }
                                        }
                                    } else {
                                        app.push_chat_line(
                                            "[roam] invalid role (none|viewer|participant|editor|admin)",
                                        );
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /roles set <place_id> <principal_id> <none|viewer|participant|editor|admin> [receipt_id]",
                                    );
                                }
                            }
                            _ => app.push_chat_line(
                                "[roam] usage: /roles set <place_id> <principal_id> <none|viewer|participant|editor|admin> [receipt_id]",
                            ),
                        },
                        "/inbox" => match parts.next() {
                            Some("create") => {
                                let kind_raw = parts.next().unwrap_or("");
                                let kind = match kind_raw.to_ascii_lowercase().as_str() {
                                    "question" => Some(srx_proto::RoamRequestKind::Question),
                                    "elevation" => Some(srx_proto::RoamRequestKind::Elevation),
                                    "make-thing" | "makething" => {
                                        Some(srx_proto::RoamRequestKind::MakeThing)
                                    }
                                    "sign-in" | "signin" => {
                                        Some(srx_proto::RoamRequestKind::SignIn)
                                    }
                                    _ => None,
                                };
                                let title = parts.collect::<Vec<_>>().join(" ");
                                if let (Some(kind), false) = (kind, title.trim().is_empty()) {
                                    match b.roam_inbox_respond(&srx_proto::RoamInboxRespondReq {
                                        decision: "create".to_owned(),
                                        kind: Some(kind),
                                        title: Some(title),
                                        place_id: Some("global".to_owned()),
                                        ..srx_proto::RoamInboxRespondReq::default()
                                    }) {
                                        Ok(item) => app.push_chat_line(&format!(
                                            "[roam] inbox created {} [{:?}] {}",
                                            item.request_id, item.kind, item.title
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /inbox create <question|elevation|make-thing|sign-in> <title>",
                                    );
                                }
                            }
                            Some(act @ ("approve" | "decline")) => {
                                let rest = parts.collect::<Vec<_>>().join(" ");
                                match parse_roam_inbox_respond_args(&rest) {
                                    Ok((rid, granted_role, approval_receipt_id)) => {
                                        let decision = if act == "approve" {
                                            "submitted"
                                        } else {
                                            "declined"
                                        };
                                        match b.roam_inbox_respond(
                                            &srx_proto::RoamInboxRespondReq {
                                                request_id: rid,
                                                decision: decision.to_owned(),
                                                response_text: String::new(),
                                                granted_role,
                                                approval_receipt_id,
                                                is_tv_kiosk: false,
                                                ..srx_proto::RoamInboxRespondReq::default()
                                            },
                                        ) {
                                            Ok(item) => app.push_chat_line(&format!(
                                                "[roam] inbox {} status={}",
                                                item.request_id, item.status
                                            )),
                                            Err(e) => {
                                                app.push_chat_line(&format!("[roam] error: {e}"))
                                            }
                                        }
                                    }
                                    Err(msg) => app.push_chat_line(msg),
                                }
                            }
                            None | Some("list") => match b.roam_inbox_list() {
                                Ok(items) => {
                                    app.roam.workspace.inbox = items.clone();
                                    app.overlay = crate::app::TuiOverlay::Roam(
                                        crate::app::RoamOverlayTab::Inbox,
                                    );
                                    let pending =
                                        items.iter().filter(|i| i.status == "pending").count();
                                    app.push_chat_line(&format!(
                                        "[roam] inbox total={} pending={pending}",
                                        items.len()
                                    ));
                                    for item in items.iter().filter(|i| i.status == "pending").take(8)
                                    {
                                        app.push_chat_line(&format!(
                                            "  {} [{:?}] {}",
                                            item.request_id, item.kind, item.title
                                        ));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some(_) => app.push_chat_line(
                                "[roam] usage: /inbox [list|create <kind> <title>|approve <id> [role] [receipt]|decline <id>]",
                            ),
                        },
                        "/steps" | "/info" => {
                            let sid = parts
                                .next()
                                .or(app.active_chat_session_id.as_deref())
                                .unwrap_or("default")
                                .to_owned();
                            let target_tab = if sub == "/info" {
                                crate::app::RoamOverlayTab::Info
                            } else {
                                crate::app::RoamOverlayTab::Steps
                            };
                            match b.roam_steps_info(&srx_proto::RoamStepsInfoReq {
                                session_id: sid,
                            }) {
                                Ok(resp) => {
                                    app.roam.workspace.steps_info = Some(resp.clone());
                                    app.overlay = crate::app::TuiOverlay::Roam(target_tab);
                                    app.push_chat_line(&format!(
                                        "[roam] session={} steps={}",
                                        resp.session_id,
                                        resp.steps.len()
                                    ));
                                    for s in resp.steps.iter().take(8) {
                                        app.push_chat_line(&format!(
                                            "  #{} {} ({})",
                                            s.step_index, s.label, s.status
                                        ));
                                    }
                                    app.push_chat_line(&format!("  overview: {}", resp.overview));
                                    app.push_chat_line(&format!("  trace: {}", resp.trace_summary));
                                    app.push_chat_line(&format!(
                                        "  prompt: {}",
                                        resp.prompt_summary
                                    ));
                                    app.push_chat_line(&format!(
                                        "  context: {}",
                                        resp.context_summary
                                    ));
                                    app.push_chat_line(&format!("  data: {}", resp.data_summary));
                                    app.push_chat_line(&format!("  tasks: {}", resp.tasks_summary));
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            }
                        }
                        "/onboard" => match parts.next() {
                            Some("reset") => match b.roam_onboarding_sync(
                                &srx_proto::RoamOnboardingDto {
                                    profile_id: "default".to_owned(),
                                    reset: true,
                                    ..srx_proto::RoamOnboardingDto::default()
                                },
                            ) {
                                Ok(dto) => app.push_chat_line(&format!(
                                    "[roam] onboarding reset step={}/12 mask=0x{:03x}",
                                    dto.current_step.saturating_add(1).min(12),
                                    dto.completed_mask
                                )),
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some("step") => {
                                if let Some(s) = parts
                                    .next()
                                    .and_then(|v| v.parse::<u8>().ok())
                                    .filter(|&s| s < 12)
                                {
                                    match b.roam_onboarding_sync(&srx_proto::RoamOnboardingDto {
                                        profile_id: "default".to_owned(),
                                        ..srx_proto::RoamOnboardingDto::default()
                                    }) {
                                        Ok(cur) => {
                                            let next = srx_proto::RoamOnboardingDto {
                                                profile_id: cur.profile_id,
                                                completed_mask: cur.completed_mask | (1u32 << s),
                                                current_step: s.saturating_add(1).min(11),
                                                dismissed: cur.dismissed,
                                                reset: false,
                                                updated_ns: 0,
                                            };
                                            match b.roam_onboarding_sync(&next) {
                                                Ok(dto) => app.push_chat_line(&format!(
                                                    "[roam] onboarding step={}/12 mask=0x{:03x}",
                                                    dto.current_step.saturating_add(1).min(12),
                                                    dto.completed_mask
                                                )),
                                                Err(e) => app
                                                    .push_chat_line(&format!("[roam] error: {e}")),
                                            }
                                        }
                                        Err(e) => {
                                            app.push_chat_line(&format!("[roam] error: {e}"))
                                        }
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /onboard step <0..11>");
                                }
                            }
                            None | Some("status") => match b.roam_onboarding_sync(&srx_proto::RoamOnboardingDto {
                                profile_id: "default".to_owned(),
                                ..srx_proto::RoamOnboardingDto::default()
                            }) {
                                Ok(dto) => app.push_chat_line(&format!(
                                    "[roam] onboarding step={}/12 mask=0x{:03x}",
                                    dto.current_step.saturating_add(1).min(12),
                                    dto.completed_mask
                                )),
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some(_) => {
                                app.push_chat_line("[roam] usage: /onboard [status|step <0..11>|reset]")
                            }
                        },
                        "/chatmode" => match parts.next() {
                            Some(m @ ("auto" | "people" | "agent")) => {
                                match b.settings_update(&srx_proto::AntigravitySettingsUpdateReq {
                                    roam_chat_mode_default: Some(m.to_owned()),
                                    ..srx_proto::AntigravitySettingsUpdateReq::default()
                                }) {
                                    Ok(s) => {
                                        app.settings_model.roam_chat_mode_default =
                                            s.roam_chat_mode_default.clone();
                                        app.roam.workspace.chat_mode =
                                            match s.roam_chat_mode_default.as_str() {
                                                "people" => srx_proto::RoamChatMode::People,
                                                "agent" => srx_proto::RoamChatMode::Agent,
                                                _ => srx_proto::RoamChatMode::Auto,
                                            };
                                        app.push_chat_line(&format!(
                                            "[roam] Chat Mode set to '{m}'."
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                }
                            }
                            _ => app.push_chat_line(&format!(
                                "[roam] Chat Mode is '{}'. Usage: /chatmode auto|people|agent",
                                app.settings_model.roam_chat_mode_default
                            )),
                        },
                        "/canvas" => {
                            let raw_args = parts.collect::<Vec<_>>().join(" ");
                            let (place_opt, tail) = parse_roam_place_prefix(&raw_args);
                            let place_id = place_opt.as_deref().unwrap_or("global");
                            let mut parts = tail.split_whitespace();
                            let op_tok = parts.next();
                            match op_tok {
                                Some("add") => {
                                    let rest: Vec<&str> = parts.collect();
                                    let (tool, text) = if rest.len() >= 2 {
                                        let maybe_tool = match rest[0].to_ascii_lowercase().as_str() {
                                            "pen" => Some(srx_proto::RoamCanvasTool::Pen),
                                            "box" => Some(srx_proto::RoamCanvasTool::Box),
                                            "ellipse" => Some(srx_proto::RoamCanvasTool::Ellipse),
                                            "line" => Some(srx_proto::RoamCanvasTool::Line),
                                            "arrow" => Some(srx_proto::RoamCanvasTool::Arrow),
                                            "text" => Some(srx_proto::RoamCanvasTool::Text),
                                            "eraser" => Some(srx_proto::RoamCanvasTool::Eraser),
                                            _ => None,
                                        };
                                        if let Some(t) = maybe_tool {
                                            (t, rest[1..].join(" "))
                                        } else {
                                            (srx_proto::RoamCanvasTool::Text, rest.join(" "))
                                        }
                                    } else {
                                        (srx_proto::RoamCanvasTool::Text, rest.join(" "))
                                    };
                                    if text.is_empty() {
                                        app.push_chat_line(
                                            "[roam] usage: /canvas [place:<id>] add [pen|box|ellipse|line|arrow|text|eraser] <text>",
                                        );
                                    } else {
                                        let payload_json =
                                            serde_json::json!({ "text": text }).to_string();
                                        match b.roam_canvas_op(&srx_proto::RoamCanvasOpReq {
                                            place_id: place_id.to_owned(),
                                            author_id: "tui-operator".to_owned(),
                                            action: "append".to_owned(),
                                            tool,
                                            payload_json,
                                            is_tv_kiosk: false,
                                        }) {
                                            Ok(ops) => app.push_chat_line(&format!(
                                                "[roam] canvas added (place={place_id}, tool={tool:?}, active ops={})",
                                                ops.len()
                                            )),
                                            Err(e) => {
                                                app.push_chat_line(&format!("[roam] error: {e}"))
                                            }
                                        }
                                    }
                                }
                                Some("undo") => match b.roam_canvas_op(&srx_proto::RoamCanvasOpReq {
                                    place_id: place_id.to_owned(),
                                    author_id: "tui-operator".to_owned(),
                                    action: "undo".to_owned(),
                                    tool: srx_proto::RoamCanvasTool::Text,
                                    payload_json: String::new(),
                                    is_tv_kiosk: false,
                                }) {
                                    Ok(ops) => app.push_chat_line(&format!(
                                        "[roam] canvas undo (place={place_id}, active ops={})",
                                        ops.len()
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                },
                                None | Some("list") => match b.roam_canvas_op(&srx_proto::RoamCanvasOpReq {
                                    place_id: place_id.to_owned(),
                                    author_id: "tui-operator".to_owned(),
                                    action: "list".to_owned(),
                                    tool: srx_proto::RoamCanvasTool::Text,
                                    payload_json: String::new(),
                                    is_tv_kiosk: false,
                                }) {
                                    Ok(ops) => {
                                        app.push_chat_line(&format!(
                                            "[roam] canvas place={place_id} ops={}",
                                            ops.len()
                                        ));
                                        for op in ops.iter().take(8) {
                                            app.push_chat_line(&format!(
                                                "  {} ({:?}): {}",
                                                op.op_id, op.tool, op.payload_json
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                },
                                Some(_) => app.push_chat_line(
                                    "[roam] usage: /canvas [place:<id>] [list|add [tool] <text>|undo]",
                                ),
                            }
                        }
                        "/invite" => match parts.next() {
                            Some("create") => {
                                match parse_roam_invite_create_args(parts.next(), parts.next()) {
                                    Ok((role, scope_place_id)) => {
                                        match b.roam_invite_create(&srx_proto::RoamInviteCreateReq {
                                            scope_place_id,
                                            scope_thing_id: None,
                                            role,
                                            max_uses: 5,
                                            ttl_secs: 3600,
                                            is_tv_kiosk: false,
                                        }) {
                                            Ok(inv) => app.push_chat_line(&format!(
                                                "[roam] invite created {} -> /r/{} ({:?})",
                                                inv.invite_id, inv.slug, inv.role
                                            )),
                                            Err(e) => {
                                                app.push_chat_line(&format!("[roam] error: {e}"))
                                            }
                                        }
                                    }
                                    Err(msg) => app.push_chat_line(msg),
                                }
                            }
                            Some("redeem") => {
                                if let (Some(slug), Some(principal)) = (parts.next(), parts.next())
                                {
                                    match b.roam_role_set(&srx_proto::RoamRoleSetReq {
                                        principal_id: principal.to_owned(),
                                        principal_kind: "person".to_owned(),
                                        invite_slug: Some(slug.to_owned()),
                                        ..srx_proto::RoamRoleSetReq::default()
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] redeemed /r/{slug} for {} -> {} ({:?})",
                                            resp.principal_id, resp.place_id, resp.role
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /invite redeem <slug> <principal_id>",
                                    );
                                }
                            }
                            Some("revoke") => {
                                if let Some(inv_id) = parts.next() {
                                    match b.roam_invite_revoke(&srx_proto::RoamInviteRevokeReq {
                                        invite_id: inv_id.to_owned(),
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(_) => app.push_chat_line(&format!(
                                            "[roam] invite revoked {inv_id}"
                                        )),
                                        Err(e) => {
                                            app.push_chat_line(&format!("[roam] error: {e}"))
                                        }
                                    }
                                } else {
                                    app.push_chat_line("[roam] usage: /invite revoke <invite_id>");
                                }
                            }
                            None | Some("list") => match b.roam_invite_list() {
                                Ok(resp) => {
                                    let now_ns = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_nanos() as i64)
                                        .unwrap_or(0);
                                    let active_count = resp
                                        .invites
                                        .iter()
                                        .filter(|i| {
                                            i.revoked_ns.is_none()
                                                && (i.expires_ns <= 0 || now_ns < i.expires_ns)
                                                && (i.max_uses == 0 || i.used_count < i.max_uses)
                                        })
                                        .count();
                                    app.push_chat_line(&format!(
                                        "[roam] invites={} (active={active_count})",
                                        resp.invites.len()
                                    ));
                                    for inv in resp
                                        .invites
                                        .iter()
                                        .filter(|i| i.revoked_ns.is_none())
                                        .take(8)
                                    {
                                        app.push_chat_line(&format_tui_roam_invite_line(
                                            inv, now_ns,
                                        ));
                                    }
                                }
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            },
                            Some(_) => app.push_chat_line(
                                "[roam] usage: /invite [list|create [viewer|participant|editor] [place]|redeem <slug> <principal>|revoke <id>]",
                            ),
                        },
                        "/thing" => match parts.next() {
                            Some("create") => {
                                if let (Some(place_id), Some(kind_s), Some(mode_s)) =
                                    (parts.next(), parts.next(), parts.next())
                                {
                                    let title = parts.collect::<Vec<_>>().join(" ");
                                    if title.trim().is_empty() {
                                        app.push_chat_line(
                                            "[roam] usage: /thing create <place> <kind> <inherit|override|disable> <title>",
                                        );
                                    } else {
                                        match parse_roam_thing_create_args(kind_s, mode_s) {
                                            Ok((kind, inherit_mode)) => {
                                                let thing_id =
                                                    tui_roam_thing_id(place_id, kind, &title);
                                                match b.roam_thing_upsert(&srx_proto::RoamThingDto {
                                                    thing_id,
                                                    place_id: place_id.to_owned(),
                                                    kind,
                                                    inherit_mode,
                                                    title,
                                                    payload_json: "{}".to_owned(),
                                                    updated_ns: 0,
                                                }) {
                                                    Ok(t) => app.push_chat_line(&format!(
                                                        "[roam] thing saved {} on {} ({:?}, {:?})",
                                                        t.thing_id,
                                                        t.place_id,
                                                        t.kind,
                                                        t.inherit_mode
                                                    )),
                                                    Err(e) => app.push_chat_line(&format!(
                                                        "[roam] error: {e}"
                                                    )),
                                                }
                                            }
                                            Err(msg) => app.push_chat_line(msg),
                                        }
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /thing create <place> <kind> <inherit|override|disable> <title>",
                                    );
                                }
                            }
                            target => {
                                let pid = target.unwrap_or("global");
                                match b.roam_place_list(&srx_proto::RoamPlaceListReq {
                                    include_archived: false,
                                    include_config_things: true,
                                    limit: 200,
                                }) {
                                    Ok(resp) => {
                                        let resolved = srx_kit::roam::resolve_inherited_things(
                                            &resp.places,
                                            &resp.things,
                                            pid,
                                        );
                                        app.push_chat_line(&format!(
                                            "[roam] effective things for {pid}: {}",
                                            resolved.len()
                                        ));
                                        for rt in resolved.iter().take(12) {
                                            let inh = rt
                                                .inherited_from
                                                .as_deref()
                                                .map(|p| format!(" [inherited from {p}]"))
                                                .unwrap_or_default();
                                            app.push_chat_line(&format!(
                                                "  {} ({:?}, {:?}){inh}",
                                                rt.thing.title, rt.thing.kind, rt.thing.inherit_mode
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                }
                            }
                        },
                        "/presence" => match parts.next() {
                            Some("join") => {
                                if let Some(name) = parts.next() {
                                    let sid = parts.next().unwrap_or("default").to_owned();
                                    let slug: String = name
                                        .to_ascii_lowercase()
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .collect();
                                    let principal_id = format!(
                                        "tui-{}",
                                        if slug.is_empty() { "user" } else { &slug }
                                    );
                                    match b.roam_presence_sync(&srx_proto::RoamPresenceSyncReq {
                                        session_id: sid,
                                        member: Some(srx_proto::RoamPresenceDto {
                                            principal_id,
                                            display_name: name.to_owned(),
                                            is_agent: false,
                                            role: srx_proto::RoamRole::Participant,
                                            cursor_x: None,
                                            cursor_y: None,
                                            last_seen_ns: 0,
                                        }),
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] joined presence session={} count={}",
                                            resp.session_id,
                                            resp.members.len()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                } else {
                                    app.push_chat_line(
                                        "[roam] usage: /presence join <display_name> [session_id]",
                                    );
                                }
                            }
                            Some("leave") => {
                                let principal_id = parts.next().unwrap_or("tui-operator").to_owned();
                                let sid = parts.next().unwrap_or("default").to_owned();
                                match b.roam_presence_sync(&srx_proto::RoamPresenceSyncReq {
                                    session_id: sid,
                                    member: Some(srx_proto::RoamPresenceDto {
                                        principal_id,
                                        display_name: String::new(),
                                        is_agent: false,
                                        role: srx_proto::RoamRole::Participant,
                                        cursor_x: None,
                                        cursor_y: None,
                                        last_seen_ns: -1,
                                    }),
                                }) {
                                    Ok(resp) => app.push_chat_line(&format!(
                                        "[roam] left presence session={} count={}",
                                        resp.session_id,
                                        resp.members.len()
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                }
                            }
                            other => {
                                let sid = other.unwrap_or("default").to_owned();
                                match b.roam_presence_sync(&srx_proto::RoamPresenceSyncReq {
                                    session_id: sid,
                                    member: None,
                                }) {
                                    Ok(resp) => {
                                        app.push_chat_line(&format!(
                                            "[roam] presence session={} count={}",
                                            resp.session_id,
                                            resp.members.len()
                                        ));
                                        for m in resp.members.iter().take(12) {
                                            app.push_chat_line(&format!(
                                                "  {} ({:?})",
                                                m.display_name, m.role
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                }
                            }
                        },
                        "/read-mark" => {
                            let sid = parts.next().unwrap_or("default").to_owned();
                            let ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or(0);
                            match b.roam_read_mark(&srx_proto::RoamReadMarkReq {
                                session_id: sid.clone(),
                                principal_id: "tui-operator".to_owned(),
                                last_answered_ns: ts,
                            }) {
                                Ok(()) => app.push_chat_line(&format!(
                                    "[roam] marked read session={sid} ts={ts}"
                                )),
                                Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                            }
                        }
                        "/roam-handoff" => {
                            if let Some(sid) = parts.next() {
                                let summary = parts.collect::<Vec<_>>().join(" ");
                                if summary.trim().is_empty() {
                                    app.push_chat_line(
                                        "[roam] usage: /roam-handoff <session_id> <summary>",
                                    );
                                } else {
                                    match b.roam_handoff_reset(&srx_proto::RoamHandoffResetReq {
                                        session_id: sid.to_owned(),
                                        summary,
                                        is_tv_kiosk: false,
                                    }) {
                                        Ok(resp) => app.push_chat_line(&format!(
                                            "[roam] handoff saved session={} bytes={} redacted={}",
                                            resp.session_id,
                                            resp.scrubbed_bytes,
                                            resp.secrets_redacted
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                    }
                                }
                            } else {
                                app.push_chat_line(
                                    "[roam] usage: /roam-handoff <session_id> <summary>",
                                );
                            }
                        }
                        "/search-msg" => {
                            let raw_args = parts.collect::<Vec<_>>().join(" ");
                            let (place_id, query) = parse_roam_place_prefix(&raw_args);
                            if query.is_empty() {
                                app.push_chat_line(
                                    "[roam] usage: /search-msg [place:<id>] <query>",
                                );
                            } else {
                                match b.roam_search_messages(&srx_proto::RoamSearchMessagesReq {
                                    query: query.clone(),
                                    place_id,
                                    limit: 20,
                                }) {
                                    Ok(resp) => {
                                        app.push_chat_line(&format!(
                                            "[roam] search '{query}' hits={}",
                                            resp.hits.len()
                                        ));
                                        for h in resp.hits.iter().take(8) {
                                            let snippet = app.scrub_text(&h.snippet);
                                            app.push_chat_line(&format!(
                                                "  [{}] {}: {}",
                                                h.session_id, h.sender_label, snippet
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[roam] error: {e}")),
                                }
                            }
                        }
                        _ => app.push_chat_line(&format!(
                            "[roam] {line} — use `srx roam` CLI for full action."
                        )),
                    }
                } else {
                    app.push_chat_line(&format!(
                        "[roam] {line} — standalone mode (no --state-dir configured). Use `srx roam` CLI."
                    ));
                }
            }
            SlashCommandResult::HandoffCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(provider), Some(tid)) =
                        (parts.next(), app.active_thread_id.clone())
                    {
                        let model = parts.next().unwrap_or("default");
                        match b.thread_handoff(&srx_proto::ThreadHandoffReq {
                            source_thread_id: tid,
                            target_provider: provider.to_owned(),
                            target_model: model.to_owned(),
                            summary: None,
                            create_worktree: false,
                        }) {
                            Ok(resp) => {
                                sync_thread_handoff_local(app, &resp.target_thread);
                                app.push_chat_line(&format!(
                                    "[handoff] {} -> {} [{}/{}]",
                                    resp.source_thread_id,
                                    resp.target_thread.id,
                                    resp.target_thread.provider,
                                    resp.target_thread.model
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[handoff] {e}")),
                        }
                    } else {
                        app.push_chat_line("[handoff] usage: /handoff <provider> [model]");
                    }
                } else {
                    app.push_chat_line("[handoff] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CheckpointCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        let turn_index = app
                            .threads
                            .iter()
                            .find(|t| t.id == tid)
                            .map_or(1, |t| t.turn_count.saturating_add(1));
                        let label = (!arg.trim().is_empty()).then(|| arg.trim().to_owned());
                        match b.thread_checkpoint_create(&srx_proto::ThreadCheckpointCreateReq {
                            thread_id: tid,
                            turn_index,
                            label,
                        }) {
                            Ok(cp) => {
                                sync_thread_checkpoint_local(app, &cp);
                                app.push_chat_line(&format!(
                                    "[checkpoint] saved {} (turn={}) tree={}",
                                    cp.id, cp.turn_index, cp.tree_oid
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[checkpoint] {e}")),
                        }
                    } else {
                        app.push_chat_line("[checkpoint] no active thread selected");
                    }
                } else {
                    app.push_chat_line("[checkpoint] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::RevertCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let (Some(cp_id), Some(tid)) = (parts.next(), app.active_thread_id.clone()) {
                        let expected_tree_oid = parts.next().map(str::to_owned);
                        match b.thread_checkpoint_revert(&srx_proto::ThreadCheckpointRevertReq {
                            thread_id: tid,
                            checkpoint_id: cp_id.to_owned(),
                            revert_files: true,
                            expected_tree_oid,
                        }) {
                            Ok(r) => app.push_chat_line(&format!(
                                "[revert] {} tree={} files={}",
                                r.checkpoint_id, r.restored_tree_oid, r.reverted_files
                            )),
                            Err(e) => app.push_chat_line(&format!("[revert] {e}")),
                        }
                    } else {
                        app.push_chat_line("[revert] usage: /revert <checkpoint_id> [tree_oid]");
                    }
                } else {
                    app.push_chat_line("[revert] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CheckpointsCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        match b.thread_checkpoint_list(&srx_proto::ThreadCheckpointListReq {
                            thread_id: tid,
                        }) {
                            Ok(list) => {
                                app.push_chat_line(&format!(
                                    "[checkpoints] {} checkpoint(s)",
                                    list.len()
                                ));
                                for cp in list.iter().take(12) {
                                    app.push_chat_line(&format!(
                                        "  {} t{} {} [{}] ({})",
                                        cp.id,
                                        cp.turn_index,
                                        cp.label,
                                        cp.tree_oid,
                                        cp.diff_summary
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[checkpoints] {e}")),
                        }
                    } else {
                        app.push_chat_line("[checkpoints] no active thread selected");
                    }
                } else {
                    app.push_chat_line(
                        "[checkpoints] Standalone mode (no --state-dir configured).",
                    );
                }
            }
            SlashCommandResult::QueueCmd =>
            {
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(tid) = app.active_thread_id.clone() {
                        match b.thread_queue_list(&srx_proto::ThreadQueueListReq { thread_id: tid })
                        {
                            Ok(list) => {
                                app.push_chat_line(&format!("[queue] {} item(s)", list.len()));
                                for item in list.iter().take(12) {
                                    app.push_chat_line(&format!(
                                        "  {} [{}] {}",
                                        item.id,
                                        item.mode.as_str(),
                                        item.prompt
                                    ));
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[queue] {e}")),
                        }
                    } else {
                        app.push_chat_line("[queue] no active thread selected");
                    }
                } else {
                    app.push_chat_line("[queue] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::CommitCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.splitn(2, ' ');
                    if let (Some(wt_id), Some(msg)) = (parts.next(), parts.next()) {
                        match b.worktree_commit(&srx_proto::WorktreeCommitReq {
                            worktree_id: wt_id.to_owned(),
                            message: msg.trim().to_owned(),
                            stage_all: true,
                        }) {
                            Ok(r) => app.push_chat_line(&format!(
                                "[commit] {} on {} ({})",
                                r.commit_oid, r.branch, r.summary
                            )),
                            Err(e) => app.push_chat_line(&format!("[commit] {e}")),
                        }
                    } else {
                        app.push_chat_line("[commit] usage: /commit <worktree_id> <message>");
                    }
                } else {
                    app.push_chat_line("[commit] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::PushCmd(arg) => {
                if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
                    app.push_chat_line("[push] Worktree push blocked in AirgapLocal mode.");
                } else {
                    #[cfg(not(unix))]
                    let _ = arg;
                    #[cfg(unix)]
                    if let Some(b) = bridge {
                        let mut parts = arg.split_whitespace();
                        if let Some(wt_id) = parts.next() {
                            let remote = parts.next().map(str::to_owned);
                            match b.worktree_push(&srx_proto::WorktreePushReq {
                                worktree_id: wt_id.to_owned(),
                                remote,
                                set_upstream: false,
                                approval_actor: Some("tui-operator".to_owned()),
                            }) {
                                Ok(r) => app.push_chat_line(&format!(
                                    "[push] {} -> {} ({})",
                                    r.branch, r.remote, r.message
                                )),
                                Err(e) => app.push_chat_line(&format!("[push] {e}")),
                            }
                        } else {
                            app.push_chat_line("[push] usage: /push <worktree_id> [remote]");
                        }
                    } else {
                        app.push_chat_line("[push] Standalone mode (no --state-dir configured).");
                    }
                }
            }
            SlashCommandResult::PrDraftCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    if let Some(wt_id) = parts.next() {
                        let base_branch = parts
                            .next()
                            .map(str::to_owned)
                            .or_else(|| Some(app.settings_model.default_pr_base_branch.clone()));
                        match b.worktree_pr_draft(&srx_proto::WorktreePrDraftReq {
                            worktree_id: wt_id.to_owned(),
                            base_branch,
                            title: None,
                        }) {
                            Ok(d) => app.push_chat_line(&format!(
                                "[pr] {} ({} -> {}, {} files)",
                                d.title, d.head_branch, d.base_branch, d.files_changed
                            )),
                            Err(e) => app.push_chat_line(&format!("[pr] {e}")),
                        }
                    } else {
                        app.push_chat_line("[pr] usage: /pr <worktree_id> [base_branch]");
                    }
                } else {
                    app.push_chat_line("[pr] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ConnectCmd(_) => {
                let eff_port = app
                    .settings_model
                    .control_plane_port
                    .saturating_add(app.settings_model.control_plane_port_offset);
                app.push_chat_line(&format!(
                    "[connect] bind=127.0.0.1:{eff_port} pending_devices={} | Run 'srx connect --qr' and approve via 'srx pair approve <id>'.",
                    app.pending_device_approvals
                ));
            }
            SlashCommandResult::ZedCmd(_) | SlashCommandResult::EditorCmd(_) => {}
            SlashCommandResult::DeltaCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let mut parts = arg.split_whitespace();
                    let sub = parts.next().unwrap_or("status");
                    match sub {
                        "status" | "ops" => {
                            if let Ok(snap) = b.fetch_delta_snapshot() {
                                app.zed_delta.apply_daemon_snapshot(&snap);
                                app.push_chat_line(&format!(
                                    "[delta] (srxd) worktree={} ops={} worktrees={} comments={}",
                                    snap.active_worktree_id,
                                    snap.ops.len(),
                                    snap.worktrees.len(),
                                    snap.comments.len()
                                ));
                            }
                        }
                        "fork" => {
                            let name = parts.next().unwrap_or("branch").to_owned();
                            let from_op_id = app
                                .zed_delta
                                .worktrees
                                .get(&app.zed_delta.active_worktree_id)
                                .map_or(0, |w| w.head_op_id);
                            match b.fork_delta_worktree(&srx_proto::DeltaForkReq {
                                name,
                                from_op_id,
                                thread_id: app.zed_delta.active_thread_id.clone(),
                            }) {
                                Ok(wt) => {
                                    let _ = b.switch_delta_worktree(&srx_proto::DeltaSwitchReq {
                                        worktree_id: wt.id.clone(),
                                    });
                                    if let Ok(snap) = b.fetch_delta_snapshot() {
                                        app.zed_delta.apply_daemon_snapshot(&snap);
                                    }
                                    app.push_chat_line(&format!(
                                        "[delta] (srxd) forked virtual worktree {} ({})",
                                        wt.id, wt.name
                                    ));
                                }
                                Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                            }
                        }
                        "switch" => {
                            if let Some(wt_id) = parts.next() {
                                match b.switch_delta_worktree(&srx_proto::DeltaSwitchReq {
                                    worktree_id: wt_id.to_owned(),
                                }) {
                                    Ok(wt) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) active worktree={}",
                                            wt.id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "rewind" => {
                            if let Some(op_s) = parts.next()
                                && let Ok(target_op_id) = op_s.parse::<u64>()
                            {
                                match b.rewind_delta(&srx_proto::DeltaRewindReq {
                                    worktree_id: app.zed_delta.active_worktree_id.clone(),
                                    target_op_id,
                                }) {
                                    Ok(wt) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) rewound {} to op {}",
                                            wt.id, wt.head_op_id
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "blame" => {
                            if let Some(target) = parts.next()
                                && let Some((file, line_s)) = target.rsplit_once(':')
                                && let Ok(line_1based) = line_s.parse::<usize>()
                            {
                                match b.blame_delta(&srx_proto::DeltaBlameReq {
                                    file_path: file.to_owned(),
                                    line_1based,
                                }) {
                                    Ok(resp) => {
                                        if let Some(op) = resp.op {
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) blame {file}:{line_1based} -> {} (#{}): {}",
                                                op.author_label, op.op_id, op.summary
                                            ));
                                        } else {
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) no provenance at {file}:{line_1based}"
                                            ));
                                        }
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "comment" => {
                            if let Some(target) = parts.next()
                                && let Some((file, line_s)) = target.rsplit_once(':')
                                && let Ok(line_1based) = line_s.parse::<usize>()
                            {
                                let body = parts.collect::<Vec<_>>().join(" ");
                                if !body.is_empty() {
                                    match b.comment_delta(&srx_proto::DeltaCommentReq {
                                        action: "add".to_owned(),
                                        comment_id: None,
                                        thread_id: app.zed_delta.active_thread_id.clone(),
                                        file_path: file.to_owned(),
                                        line_1based,
                                        op_id: 0,
                                        author: "tui".to_owned(),
                                        body,
                                        resolved: false,
                                    }) {
                                        Ok(c) => {
                                            if let Ok(snap) = b.fetch_delta_snapshot() {
                                                app.zed_delta.apply_daemon_snapshot(&snap);
                                            }
                                            app.push_chat_line(&format!(
                                                "[delta] (srxd) added comment #{} at {}:{}",
                                                c.id, c.file_path, c.line_1based
                                            ));
                                        }
                                        Err(e) => {
                                            app.push_chat_line(&format!("[delta] (srxd) {e}"))
                                        }
                                    }
                                }
                            }
                        }
                        "resolve" => {
                            if let Some(id_s) = parts.next()
                                && let Ok(comment_id) = id_s.parse::<u64>()
                            {
                                match b.comment_delta(&srx_proto::DeltaCommentReq {
                                    action: "resolve".to_owned(),
                                    comment_id: Some(comment_id),
                                    thread_id: String::new(),
                                    file_path: String::new(),
                                    line_1based: 0,
                                    op_id: 0,
                                    author: String::new(),
                                    body: String::new(),
                                    resolved: true,
                                }) {
                                    Ok(c) => {
                                        if let Ok(snap) = b.fetch_delta_snapshot() {
                                            app.zed_delta.apply_daemon_snapshot(&snap);
                                        }
                                        app.push_chat_line(&format!(
                                            "[delta] (srxd) comment #{} resolved={}",
                                            c.id, c.resolved
                                        ));
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        "share" => {
                            if let (Some(thread_id), Some(relay_url)) = (parts.next(), parts.next())
                            {
                                match b.share_delta(&srx_proto::DeltaShareReq {
                                    thread_id: thread_id.to_owned(),
                                    relay_url: relay_url.to_owned(),
                                }) {
                                    Ok(r) => {
                                        app.push_chat_line(&format!("[delta] (srxd) {}", r.link))
                                    }
                                    Err(e) => app.push_chat_line(&format!("[delta] (srxd) {e}")),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            SlashCommandResult::CollabCmd(arg) => {
                match crate::zed::parse_tui_collab_command(&arg, false) {
                    Err(err) => app.push_chat_line(&format!("[collab] error: {err}")),
                    Ok(action) => {
                        #[cfg(not(unix))]
                        {
                            let _ = action;
                            app.push_chat_line(
                                "[collab] Standalone mode (no --state-dir configured).",
                            );
                        }
                        #[cfg(unix)]
                        if let Some(b) = bridge {
                            match action {
                                crate::zed::TuiCollabAction::Join {
                                    thread_id,
                                    relay_url,
                                } => {
                                    let egress = if relay_url.is_some() {
                                        srx_proto::EgressTier::InternetRelay
                                    } else {
                                        srx_proto::EgressTier::LanVpnMesh
                                    };
                                    match b.collab_join(&srx_proto::CollabJoinReq {
                                        thread_id,
                                        relay_url,
                                        egress,
                                        plane: srx_proto::SocketPlane::Client,
                                        proto_version: srx_proto::ProtoVersion::CURRENT,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] joined={} room={} peers={}",
                                            r.joined, r.room_id, r.peer_count
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Leave { room_id } => {
                                    match b.collab_leave(&srx_proto::CollabLeaveReq { room_id }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] left={} idle_reap={}",
                                            r.left, r.idle_reap_started
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Follow { target_node_id } => {
                                    match b.collab_follow(&srx_proto::CollabFollowReq {
                                        target_node_id,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] following={}",
                                            r.following_node_id.is_some()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                                crate::zed::TuiCollabAction::Voice {
                                    room_id,
                                    muted,
                                    deafened,
                                } => match b.collab_voice_state(&srx_proto::CollabVoiceStateReq {
                                    room_id,
                                    muted,
                                    deafened,
                                }) {
                                    Ok(r) => app.push_chat_line(&format!(
                                        "[collab] muted={} deafened={}",
                                        r.muted, r.deafened
                                    )),
                                    Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                },
                                crate::zed::TuiCollabAction::Cursors { room_id } => {
                                    match b.collab_peer_cursors(&srx_proto::CollabPeerCursorsReq {
                                        room_id,
                                        doc_id: None,
                                    }) {
                                        Ok(r) => app.push_chat_line(&format!(
                                            "[collab] peer_cursors={}",
                                            r.cursors.len()
                                        )),
                                        Err(e) => app.push_chat_line(&format!("[collab] {e}")),
                                    }
                                }
                            }
                        } else {
                            app.push_chat_line(
                                "[collab] Standalone mode (no --state-dir configured).",
                            );
                        }
                    }
                }
            }
            SlashCommandResult::ScheduleCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(rest) = arg.strip_prefix("create ") {
                        let parts: Vec<&str> = rest.splitn(6, ' ').collect();
                        if parts.len() == 6 {
                            let cron = parts[..5].join(" ");
                            let prompt = parts[5].trim().to_owned();
                            let repo_root = workspace_root
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            match b.schedule_create(&srx_proto::ScheduleCreateReq {
                                repo_root,
                                cron_expr: Some(cron),
                                one_shot_delay_secs: None,
                                prompt_text: prompt,
                                autonomy_mode: Some(0),
                                egress_tier: Some(0),
                                enabled: true,
                            }) {
                                Ok(rec) => app.push_chat_line(&format!(
                                    "[schedule] created {} ({})",
                                    rec.automation_id, rec.cron_expr
                                )),
                                Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[schedule] usage: /schedule create <m h dom mon dow> <prompt>",
                            );
                        }
                    } else if let Some(rest) = arg.strip_prefix("toggle ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(id), Some(flag)) = (parts.next(), parts.next())
                            && let Ok(enabled) = flag.trim().parse::<bool>()
                        {
                            match b.schedule_toggle(&srx_proto::ScheduleToggleReq {
                                automation_id: id.trim().to_owned(),
                                enabled,
                            }) {
                                Ok(rec) => app.push_chat_line(&format!(
                                    "[schedule] {} enabled={}",
                                    rec.automation_id, rec.enabled
                                )),
                                Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[schedule] usage: /schedule toggle <id> <true|false>",
                            );
                        }
                    } else if let Some(id) = arg.strip_prefix("run ") {
                        match b.schedule_run_now(&srx_proto::ScheduleIdReq {
                            automation_id: id.trim().to_owned(),
                        }) {
                            Ok(rec) => app.push_chat_line(&format!(
                                "[schedule] triggered {}",
                                rec.automation_id
                            )),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    } else if let Some(id) = arg.strip_prefix("delete ") {
                        match b.schedule_delete(&srx_proto::ScheduleIdReq {
                            automation_id: id.trim().to_owned(),
                        }) {
                            Ok(_) => app.push_chat_line("[schedule] deleted task."),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    } else {
                        match b.schedule_list() {
                            Ok(rows) => app.push_chat_line(&format!(
                                "[schedule] {} task(s) registered.",
                                rows.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[schedule] {e}")),
                        }
                    }
                } else {
                    app.push_chat_line("[schedule] Standalone mode (no --state-dir configured).");
                }
            }
            SlashCommandResult::ForkCmd(arg) => {
                app.push_chat_line(&format!("[fork] requested ({arg})"));
                #[cfg(unix)]
                if let Some(b) = bridge {
                    let isolated = arg.contains("--worktree");
                    match b.session_fork(&srx_proto::SessionForkReq {
                        session_id: "active".to_owned(),
                        turn_index: None,
                        isolated_worktree: isolated,
                        worktree_slug: None,
                    }) {
                        Ok(r) => app.push_chat_line(&format!(
                            "[fork] {} -> {} ({})",
                            r.parent_session_id, r.new_session_id, r.workspace_path
                        )),
                        Err(e) => app.push_chat_line(&format!("[fork] {e}")),
                    }
                }
            }
            SlashCommandResult::LearnCmd(arg) => {
                #[cfg(not(unix))]
                let _ = arg;
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(sha_raw) = arg.strip_prefix("apply ") {
                        let sha = sha_raw.trim();
                        let Some(draft) = app.last_learn_draft.clone() else {
                            app.push_chat_line("[learn] no pending draft to apply.");
                            return TuiLoopAction::Continue;
                        };
                        match b.learn_apply(&srx_proto::LearnApplyReq {
                            kind: draft.kind,
                            slug: draft.slug,
                            markdown: draft.markdown,
                            confirmed_sha256_hex: sha.to_owned(),
                        }) {
                            Ok(r) => {
                                app.last_learn_draft = None;
                                app.push_chat_line(&format!(
                                    "[learn] applied {} ({} B)",
                                    r.target_rel_path, r.bytes_written
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[learn] {e}")),
                        }
                        return TuiLoopAction::Continue;
                    }
                    let mut parts = arg.splitn(3, ' ');
                    let (Some(kind), Some(slug), Some(summary)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        app.push_chat_line(
                            "[learn] usage: /learn <rule|skill> <slug> <summary> | /learn apply <sha256>",
                        );
                        return TuiLoopAction::Continue;
                    };
                    match b.learn_draft(&srx_proto::LearnDraftReq {
                        kind: kind.to_owned(),
                        slug: slug.to_owned(),
                        title: slug.replace('-', " "),
                        body: summary.to_owned(),
                    }) {
                        Ok(d) => {
                            let short = &d.content_sha256_hex[..d.content_sha256_hex.len().min(12)];
                            app.push_chat_line(&format!(
                                "[learn] draft {} sha256={short} (redactions={})",
                                d.target_rel_path, d.redaction_count
                            ));
                            app.last_learn_draft = Some(d);
                        }
                        Err(e) => app.push_chat_line(&format!("[learn] {e}")),
                    }
                } else {
                    app.push_chat_line(&format!("[learn] draft ready for review: {arg}"));
                }
            }
            SlashCommandResult::GrillMeCmd(arg) => {
                app.push_chat_line(&format!("[grill-me] interview topic: {arg}"));
            }
            SlashCommandResult::TeamworkCmd(_)
            | SlashCommandResult::BoostCmd(_)
            | SlashCommandResult::AskCmd(_)
            | SlashCommandResult::ThinkingCycled(_)
            | SlashCommandResult::AuxTabCycled(_)
            | SlashCommandResult::OpenedIdeWorkbench(_)
            | SlashCommandResult::OpenedEvalGate
            | SlashCommandResult::OpenedIdentity
            | SlashCommandResult::OpenedTool(_)
            | SlashCommandResult::ZenModeToggled(_) => {}
            SlashCommandResult::IdentityCmd(arg) => {
                handle_identity_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::PtcCmd(arg) => {
                handle_ptc_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::BrowserCmd(arg) => {
                app.push_chat_line(&format!("[browser] {arg}"));
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(url) = arg
                        .strip_prefix("open ")
                        .or_else(|| arg.strip_prefix("nav "))
                    {
                        match b.browser_navigate(&srx_proto::BrowserNavigateReq {
                            profile: "default".to_owned(),
                            url: url.trim().to_owned(),
                            elements: Vec::new(),
                        }) {
                            Ok(v) => app.push_chat_line(&format!("[browser] {v}")),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("profile") {
                        let profile = rest.trim();
                        let name = if profile.is_empty() {
                            "default".to_owned()
                        } else {
                            profile.to_owned()
                        };
                        match b.browser_open(&srx_proto::BrowserOpenReq {
                            profile: name,
                            user_agent_override: None,
                            preview_proxy_only: true,
                            allow_downloads: false,
                        }) {
                            Ok(v) => app.push_chat_line(&format!("[browser] profile {v}")),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if arg.trim() == "snapshot" {
                        match b.browser_snapshot(&srx_proto::BrowserSnapshotReq {
                            profile: "default".to_owned(),
                            max_tokens: 1500,
                        }) {
                            Ok(s) => {
                                app.browser_url = s.profile.clone();
                                app.browser_frame_epoch = s.frame_epoch;
                                app.browser_refs = s
                                    .elements
                                    .iter()
                                    .take(64)
                                    .map(|e| crate::app::BrowserTextRef {
                                        handle: e.handle.clone(),
                                        role: e.role.clone(),
                                        accessible_name: e.accessible_name.clone(),
                                    })
                                    .collect();
                                app.push_chat_line(&format!(
                                    "[browser] snapshot {} ref(s) epoch={} profile={}",
                                    s.elements.len(),
                                    s.frame_epoch,
                                    s.profile
                                ));
                                let lines: Vec<String> = app
                                    .browser_refs
                                    .iter()
                                    .take(16)
                                    .map(|r| {
                                        format!(
                                            "[browser] {} [{}] {}",
                                            r.handle, r.role, r.accessible_name
                                        )
                                    })
                                    .collect();
                                for line in lines {
                                    app.push_chat_line(&line);
                                }
                            }
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("act ") {
                        let mut parts = rest.split_whitespace();
                        if let Some(handle) = parts.next() {
                            let epoch = parts
                                .next()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(app.browser_frame_epoch);
                            match b.browser_act(&srx_proto::BrowserActReq {
                                profile: "default".to_owned(),
                                target: srx_proto::BrowserElementRefDto {
                                    handle: handle.to_owned(),
                                    frame_epoch: epoch,
                                    role: "button".to_owned(),
                                    accessible_name: String::new(),
                                },
                                action_json: r#"{"kind":"click"}"#.to_owned(),
                            }) {
                                Ok(_) => app.push_chat_line(&format!(
                                    "[browser] acted on {handle} (epoch={epoch})"
                                )),
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        } else {
                            app.push_chat_line("[browser] usage: /browser act <@eN> [epoch]");
                        }
                    } else if arg.trim() == "logs" {
                        match b.browser_logs(&srx_proto::BrowserLogsReq {
                            profile: "default".to_owned(),
                        }) {
                            Ok(l) => app.push_chat_line(&format!(
                                "[browser] logs console={} network={}",
                                l.console.len(),
                                l.network.len()
                            )),
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("add-to-chat ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(handle), Some(epoch_raw)) = (parts.next(), parts.next())
                            && let Ok(frame_epoch) = epoch_raw.trim().parse::<u64>()
                        {
                            match b.browser_add_to_chat(&srx_proto::BrowserAddToChatReq {
                                profile: "default".to_owned(),
                                handle: handle.trim().to_owned(),
                                frame_epoch,
                            }) {
                                Ok(sel) => attach_browser_selection(app, &sel),
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[browser] usage: /browser add-to-chat <@eN> <epoch>",
                            );
                        }
                    } else if arg.trim() == "drop" {
                        app.browser_context.clear();
                        app.push_chat_line("[browser] dropped the waiting page content");
                    } else if matches!(arg.trim(), "list" | "back" | "forward" | "reload") {
                        let action = arg.trim().to_owned();
                        match b.browser_history(&srx_proto::BrowserHistoryReq {
                            profile: "default".to_owned(),
                            action,
                        }) {
                            Ok(resp) => {
                                app.browser_frame_epoch = resp.frame_epoch;
                                app.push_chat_line(&format!(
                                    "[browser] history idx={} entries={} epoch={}",
                                    resp.index,
                                    resp.entries.len(),
                                    resp.frame_epoch
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if arg.trim() == "close" || arg.starts_with("close ") {
                        let profile = arg
                            .strip_prefix("close")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("default")
                            .to_owned();
                        match b.browser_close(&srx_proto::BrowserCloseReq { profile }) {
                            Ok(resp) => {
                                app.browser_frame_epoch = 0;
                                app.push_chat_line(&format!(
                                    "[browser] profile {} closed={}",
                                    resp.profile, resp.closed
                                ));
                            }
                            Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                        }
                    } else if let Some(rest) = arg.strip_prefix("resize ") {
                        let mut parts = rest.split_whitespace();
                        if let (Some(w_raw), Some(h_raw)) = (parts.next(), parts.next())
                            && let (Ok(width), Ok(height)) =
                                (w_raw.parse::<u32>(), h_raw.parse::<u32>())
                            && width > 0
                            && height > 0
                            && width <= 4096
                            && height <= 4096
                        {
                            match b.browser_resize(&srx_proto::BrowserResizeReq {
                                profile: "default".to_owned(),
                                width,
                                height,
                            }) {
                                Ok(resp) => {
                                    app.browser_frame_epoch = resp.frame_epoch;
                                    app.push_chat_line(&format!(
                                        "[browser] viewport {}x{} (epoch={})",
                                        resp.width, resp.height, resp.frame_epoch
                                    ));
                                }
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        } else {
                            app.push_chat_line("[browser] usage: /browser resize <width> <height>");
                        }
                    } else if let Some(rest) = arg.strip_prefix("input ") {
                        let mut parts = rest.splitn(2, ' ');
                        let kind = parts.next().unwrap_or("").trim().to_ascii_lowercase();
                        let payload_json = parts
                            .next()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("{}")
                            .to_owned();
                        if kind.is_empty() {
                            app.push_chat_line(
                                "[browser] usage: /browser input <kind> [payload_json]",
                            );
                        } else if !matches!(
                            kind.as_str(),
                            "click" | "type" | "key" | "scroll" | "pinch"
                        ) {
                            app.push_chat_line(
                                "[browser] input kind must be click, type, key, scroll, or pinch.",
                            );
                        } else if payload_json.len() > 4096
                            || payload_json.chars().any(srx_proto::is_invisible_or_control)
                        {
                            app.push_chat_line(
                                "[browser] input payload exceeds 4096 bytes or contains invalid characters.",
                            );
                        } else {
                            match b.browser_input(&srx_proto::BrowserInputReq {
                                profile: "default".to_owned(),
                                frame_epoch: app.browser_frame_epoch,
                                kind,
                                payload_json,
                            }) {
                                Ok(resp) => {
                                    app.browser_frame_epoch = resp.frame_epoch;
                                    app.push_chat_line(&format!(
                                        "[browser] input accepted={} (epoch={}): {}",
                                        resp.accepted, resp.frame_epoch, resp.detail
                                    ));
                                }
                                Err(e) => app.push_chat_line(&format!("[browser] {e}")),
                            }
                        }
                    }
                }
            }
            SlashCommandResult::SpacesCmd(arg) => {
                handle_spaces_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::ViewportCmd(arg) => {
                handle_viewport_slash_cmd(app, &arg, bridge);
            }
            SlashCommandResult::MediaPreviewCmd(arg) => {
                let mut parts = arg.split_whitespace();
                let rel = parts.next().unwrap_or("");
                let page_index = parts
                    .next()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&p| p >= 1)
                    .map_or(0, |p| p.saturating_sub(1).min(4096));
                let Some(root) = workspace_root else {
                    app.push_chat_line("[media] no active workspace root");
                    return TuiLoopAction::Continue;
                };
                let kitty = crate::app::detect_kitty_graphics_support();
                match crate::app::inspect_tui_media_preview(root, rel, kitty) {
                    Ok(mut summary) => {
                        let supports_worker =
                            matches!(summary.format.as_str(), "PNG" | "JPEG" | "WebP" | "PDF")
                                || summary.rel_path.to_ascii_lowercase().ends_with(".svg");
                        if supports_worker && let Some(b) = bridge {
                            let req = srx_proto::MediaRenderPreviewReq {
                                worktree_id: String::new(),
                                rel_path: summary.rel_path.clone(),
                                max_width: 512,
                                max_height: 512,
                                page_index,
                            };
                            if let Ok(resp) = b.media_render_preview(&req) {
                                summary.dimensions = Some((resp.width, resp.height));
                                summary.daemon_png_bytes = Some(resp.png_bytes);
                                summary.daemon_blake3 = Some(resp.blake3_hex);
                            }
                        }
                        let dims = match summary.dimensions {
                            Some((w, h)) => format!("{w}x{h}"),
                            None => "n/a".to_owned(),
                        };
                        let mode = if summary.kitty_supported {
                            "kitty-graphics: ready"
                        } else {
                            "exif-metadata-only"
                        };
                        let worker_note = match summary.daemon_png_bytes {
                            Some(n) if page_index > 0 => {
                                format!(", worker={n}B p{}", page_index + 1)
                            }
                            Some(n) => format!(", worker={n}B"),
                            None => String::new(),
                        };
                        app.push_chat_line(&format!(
                            "[media] {} ({} {dims}, {} B, EXIF: {}, {mode}{worker_note})",
                            summary.rel_path, summary.format, summary.byte_len, summary.exif_note
                        ));
                        app.media_preview = Some(summary);
                    }
                    Err(e) => app.push_chat_line(&format!("[media] {e}")),
                }
            }
            SlashCommandResult::DesignCmd(arg) => {
                let trimmed = arg.trim();
                if trimmed.is_empty() {
                    app.push_chat_line("[design] status");
                } else {
                    app.push_chat_line(&format!("[design] {trimmed}"));
                }
                #[cfg(unix)]
                if let Some(b) = bridge {
                    if let Some(rest) = trimmed.strip_prefix("sourcemap ") {
                        let mut parts = rest.split_whitespace();
                        let map_rel_path = parts.next().unwrap_or("");
                        let line_raw = parts.next().unwrap_or("0");
                        let col_raw = parts.next().unwrap_or("0");
                        let path_ok = !map_rel_path.is_empty()
                            && !map_rel_path.starts_with(['/', '\\'])
                            && !map_rel_path.contains(':')
                            && !map_rel_path.chars().any(char::is_control)
                            && map_rel_path.split(['/', '\\']).all(|seg| seg != "..");
                        if !path_ok {
                            app.push_chat_line(
                                "[design] invalid map_rel_path (relative workspace path required)",
                            );
                        } else if let (Ok(generated_line), Ok(generated_column)) =
                            (line_raw.parse::<u32>(), col_raw.parse::<u32>())
                        {
                            match b.design_sourcemap_resolve(
                                &srx_proto::DesignSourcemapResolveReq {
                                    worktree_id: String::new(),
                                    map_rel_path: map_rel_path.to_owned(),
                                    generated_line,
                                    generated_column,
                                },
                            ) {
                                Ok(resp) if resp.found => app.push_chat_line(&format!(
                                    "[design] sourcemap {}:{}:{} ({})",
                                    resp.relative_path.unwrap_or_default(),
                                    resp.line.unwrap_or(0),
                                    resp.column.unwrap_or(0),
                                    resp.symbol.unwrap_or_else(|| "-".to_owned())
                                )),
                                Ok(_) => {
                                    app.push_chat_line("[design] sourcemap: no mapping found");
                                }
                                Err(e) => app.push_chat_line(&format!("[design] {e}")),
                            }
                        } else {
                            app.push_chat_line(
                                "[design] usage: /design sourcemap <map_rel_path> <line> <col>",
                            );
                        }
                    } else {
                        let rest = trimmed
                            .strip_prefix("overlay")
                            .map(str::trim)
                            .unwrap_or(trimmed);
                        let (toggle_modes, reset) = if rest == "reset" {
                            (Vec::new(), true)
                        } else {
                            let modes = rest
                                .split_whitespace()
                                .filter_map(|t| match t.to_ascii_uppercase().as_str() {
                                    "A" => Some("A".to_owned()),
                                    "G" => Some("G".to_owned()),
                                    "D" => Some("D".to_owned()),
                                    _ => None,
                                })
                                .collect();
                            (modes, false)
                        };
                        match b.design_overlay_state(&srx_proto::DesignOverlayToggleReq {
                            toggle_modes,
                            reset,
                            ..srx_proto::DesignOverlayToggleReq::default()
                        }) {
                            Ok(resp) => app.push_chat_line(&format!(
                                "[design] overlays A={} G={} D={} ({} col)",
                                resp.alignment, resp.grid, resp.dimensions, resp.grid_columns
                            )),
                            Err(e) => app.push_chat_line(&format!("[design] {e}")),
                        }
                    }
                }
            }
        },
    }
    TuiLoopAction::Continue
}

/// Runs the interactive full-screen Ratatui session on the attached terminal.
pub fn run_interactive(opts: &TuiRunOptions) -> io::Result<()> {
    let (resolved, output_cap, icon_mode, cfg_font_profile) = detect_runtime_theme_with_options(
        opts.theme.as_deref(),
        opts.cvd_safe,
        opts.ascii_icons,
        opts.nerd_font,
    );
    let requested_font = opts
        .font_profile
        .as_deref()
        .unwrap_or(cfg_font_profile.as_str());
    let exe_path = env::current_exe().ok();
    let search_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let resolved_font = resolve_desktop_font_profile(requested_font, &search_dirs);
    // Restore the terminal when the window closes (SIGHUP) or a SIGTERM
    // arrives, so the shell does not stay in raw mode. (PAIN-RATATUI-002)
    let _fatal_guard = {
        let mut escapes = Vec::new();
        write_terminal_restore_escapes(&mut escapes);
        srx_sandbox_sys::arm_terminal_restore(escapes);
        FatalRestoreGuard
    };
    enable_raw_mode()?;
    let _guard = RawTerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _ = apply_bracketed_paste(&mut stdout, true);
    let kkp_enabled = apply_kkp_attach(&mut stdout, opts.enable_kkp);
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let layout_mode = if opts.mini {
        LayoutMode::Mini
    } else {
        LayoutMode::Minimal
    };
    let mut app = TuiApp::new()
        .with_theme(resolved, output_cap, icon_mode)
        .with_font_profile(resolved_font)
        .with_layout_mode(layout_mode);
    app.esc_timeout_ms = opts.esc_timeout_ms;
    app.kkp_enabled = kkp_enabled;
    let user_surface_cfg = srx_kit::read_user_global_surface_config();
    let env_render_profile = env::var("SRX_RENDER_PROFILE").ok();
    let env_density = env::var("SRX_DENSITY").ok();
    app.apply_density_config(user_surface_cfg.density, env_density.as_deref());
    app.apply_surface_config(user_surface_cfg, env_render_profile.as_deref());
    app.surface_config_path = srx_kit::user_global_surface_config_path();

    let workspace_root = env::current_dir().ok();
    if let Some(root) = workspace_root.as_deref() {
        app.discovered_skills = crate::antigravity::discover_workspace_skills(root);
        app.discovered_commands = crate::antigravity::discover_workspace_commands(root);
        app.workspace_files = crate::antigravity::discover_workspace_files(root);
    }
    let default_ctx = PathRedactionContext {
        repo_root: workspace_root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        home_dir: env::var("HOME").ok().filter(|s| !s.is_empty()),
    };

    let mut bridge = opts.state_dir.clone().map(DaemonBridge::new);
    if let Some(b) = bridge.as_mut() {
        let _ = b.sync_into(&mut app);
    }
    apply_tui_startup_options(&mut app, opts, bridge.as_ref(), workspace_root.as_deref());
    // Recover a dirty editor draft saved by the previous quit, once at start, and keep
    // the journal on disk until the next quit writes or clears it (design/sublime.md
    // FF-176). A later /editor then never clobbers edits made in this session.
    let mut editor_journal_at_start = None;
    if let Some(b) = bridge.as_ref() {
        let dir = tui_editor_hot_exit_dir(b.state_dir(), workspace_root.as_deref());
        if let Some(_lock) = lock_tui_journal(&dir)
            && let Ok(true) = app.editor.restore_hot_exit(&dir, now_unix_secs())
        {
            editor_journal_at_start = read_tui_editor_journal(&dir);
            app.push_chat_line(&format!(
                "[editor] recovered unsaved draft {} from hot-exit",
                app.editor.rel_path
            ));
        }
    }
    let mut last_sync = Instant::now();
    let mut dirty = true;

    loop {
        if let Some(b) = bridge.as_mut()
            && last_sync.elapsed() >= Duration::from_secs(2)
        {
            if b.sync_into(&mut app) {
                dirty = true;
            }
            if let Ok(n) = b.drain_swarm_events_into(
                &mut app,
                &SwarmEventSubscribeRequest {
                    run_id: None,
                    max_events: 16,
                },
                Duration::from_millis(25),
            ) && n > 0
            {
                dirty = true;
            }
            last_sync = Instant::now();
        }
        if poll_live_chat(&mut app, bridge.as_ref()) {
            dirty = true;
        }
        if dirty {
            terminal.draw(|f| render_app(f, &app))?;
            dirty = false;
        }
        let wait_event = if app.live_chat.is_some() {
            event::poll(Duration::from_millis(40))?
        } else if bridge.is_some() {
            let remaining = Duration::from_secs(2).saturating_sub(last_sync.elapsed());
            event::poll(remaining)?
        } else {
            true
        };
        if wait_event {
            match event::read()? {
                Event::Key(key) => {
                    dirty = true;
                    if handle_key_event(
                        &mut app,
                        key,
                        &default_ctx,
                        workspace_root.as_deref(),
                        bridge.as_ref(),
                    ) == TuiLoopAction::Quit
                    {
                        if let Some(b) = bridge.as_ref() {
                            let dir =
                                tui_editor_hot_exit_dir(b.state_dir(), workspace_root.as_deref());
                            let profile = tui_editor_hot_exit_profile(workspace_root.as_deref());
                            if !persist_tui_editor_hot_exit(
                                &app.editor,
                                &dir,
                                &profile,
                                now_unix_ms(),
                                editor_journal_at_start.as_deref(),
                            ) {
                                app.push_chat_line(
                                    "[editor] Cannot save the draft. Save the file or retry.",
                                );
                                continue;
                            }
                        }
                        break;
                    }
                }
                Event::Paste(text) => {
                    dirty = true;
                    handle_paste_event(&mut app, &text);
                }
                Event::Resize(_, _) | Event::Mouse(_) => {
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn resolve_user_surface_config_path() -> Option<std::path::PathBuf> {
    srx_kit::user_global_surface_config_path()
}

/// Atomically updates `[surface].density` in `path` while preserving sibling keys and comments.
pub fn write_user_surface_density(
    path: &std::path::Path,
    density: srx_kit::UiDensity,
) -> Result<(), String> {
    srx_kit::write_user_surface_config(
        path,
        srx_kit::UserSurfaceConfig {
            profile: None,
            level_pct: None,
            backdrop_mode: None,
            density: Some(density),
            ..Default::default()
        },
    )
}

/// Atomically updates `[surface].profile` in `path` while preserving comments and other sections.
pub fn write_user_surface_profile(path: &std::path::Path, profile: &str) -> Result<(), String> {
    if profile.chars().any(char::is_control) {
        return Err("profile contains control characters".to_owned());
    }
    let Some(parsed) = srx_kit::SurfaceProfilePref::parse_loose(profile) else {
        return Err(format!(
            "invalid surface profile '{}'",
            profile.trim().to_ascii_lowercase()
        ));
    };
    srx_kit::write_user_surface_config(
        path,
        srx_kit::UserSurfaceConfig {
            profile: Some(parsed),
            level_pct: None,
            backdrop_mode: None,
            density: None,
            ..Default::default()
        },
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MarketplaceSlashAction {
    ListShards { tap: Option<String> },
    Search(srx_proto::MarketSearchReq),
}

pub(crate) fn parse_marketplace_slash_arg(arg: &str) -> MarketplaceSlashAction {
    let mut req = srx_proto::MarketSearchReq {
        limit: Some(16),
        ..srx_proto::MarketSearchReq::default()
    };
    let mut list_shards = false;
    let mut query_parts = Vec::new();
    for tok in arg.split_whitespace() {
        if tok == "shards" {
            list_shards = true;
        } else if let Some(v) = tok.strip_prefix("shard:") {
            if !v.is_empty() {
                req.shard_id = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("class:") {
            if !v.is_empty() {
                req.class = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("facet:") {
            if !v.is_empty() {
                req.facet = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("tap:") {
            if !v.is_empty() {
                req.tap = Some(v.to_owned());
            }
        } else if tok == "all" || tok == "--include-tombstone" {
            req.include_tombstone = true;
        } else {
            query_parts.push(tok);
        }
    }
    if list_shards
        && query_parts.is_empty()
        && req.shard_id.is_none()
        && req.class.is_none()
        && req.facet.is_none()
        && !req.include_tombstone
    {
        return MarketplaceSlashAction::ListShards { tap: req.tap };
    }
    if list_shards {
        query_parts.insert(0, "shards");
    }
    req.query = query_parts.join(" ");
    MarketplaceSlashAction::Search(req)
}

fn format_quota_eta(target_ns: i64, now_ns: i64) -> Option<String> {
    srx_proto::format_quota_duration_remaining(target_ns, now_ns)
}

fn parse_tui_pool_action_args(
    parts: &[&str],
    active_session_id: Option<&str>,
) -> Result<srx_proto::PoolActionReq, &'static str> {
    if parts.len() < 3 {
        return Err(
            "Usage: /accounts <reset|drain|undrain|switch|unpin|ring> <provider> <account_fp> [ring | default|pin_thread|next_turn] [session_id]",
        );
    }
    let action = match parts[0] {
        "ring" => "set_ring",
        other => other,
    };
    let ring = if action == "set_ring" {
        parts.get(3).map(|s| (*s).to_owned())
    } else {
        None
    };
    let (scope, session_id) = if action == "unpin" {
        let sid = parts
            .get(3)
            .copied()
            .filter(|s| !s.is_empty())
            .or(active_session_id.filter(|s| !s.is_empty()))
            .ok_or("unpin requires an active chat session or explicit <session_id>")?;
        (None, Some(sid.to_owned()))
    } else if action == "switch" {
        match parts.get(3).copied() {
            None => (None, None),
            Some(raw_scope) => {
                let norm = raw_scope.trim().to_ascii_lowercase();
                match norm.as_str() {
                    "default" => (Some("default".to_owned()), None),
                    "pin_thread" | "next_turn" => {
                        let sid = parts
                            .get(4)
                            .copied()
                            .filter(|s| !s.is_empty())
                            .or(active_session_id.filter(|s| !s.is_empty()))
                            .ok_or(
                                "pin_thread/next_turn requires an active chat session or explicit <session_id>",
                            )?;
                        (Some(norm), Some(sid.to_owned()))
                    }
                    _ => {
                        return Err("Invalid scope; use default, pin_thread, or next_turn.");
                    }
                }
            }
        }
    } else {
        (None, None)
    };
    Ok(srx_proto::PoolActionReq {
        action: action.to_owned(),
        provider: parts[1].to_owned(),
        account_fp: parts[2].to_owned(),
        trust_ring: ring,
        expected_token_epoch: None,
        surface_kind: None,
        scope,
        session_id,
    })
}

fn format_pool_exhaustion_line(
    pool: &srx_proto::PoolStatusResp,
    summary: Option<&srx_proto::QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    srx_proto::format_pool_exhaustion_summary(pool, summary, now_ns)
}

fn contains_tui_sensitive_marker(raw: &str) -> bool {
    let check = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("srx-rk1-")
            || lower.contains("srx-pqc-sk1:")
            || lower.contains("srx-pqc-wrap1:")
    };
    if check(raw) {
        return true;
    }
    let stripped: String = raw
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c))
        .collect();
    check(&stripped)
}

fn sanitize_tui_identity_line(raw: &str) -> String {
    use srx_policy::SecretMatcher as _;
    let matcher = LinearSecretMatcher::new();
    let (redacted_raw, _) = matcher.redact(raw);
    let mut cleaned = String::with_capacity(redacted_raw.len());
    let mut chars = redacted_raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if !srx_proto::is_invisible_or_control(ch) {
            cleaned.push(ch);
        }
    }
    let (redacted, _) = matcher.redact(&cleaned);
    if contains_tui_sensitive_marker(&redacted) {
        "[REDACTED:SRX]".to_owned()
    } else {
        redacted
    }
}

fn short_tui_identity_id(raw: &str) -> String {
    let sanitized = sanitize_tui_identity_line(raw);
    if sanitized.contains("[REDACTED") {
        sanitized
    } else {
        sanitized.chars().take(12).collect()
    }
}

fn validate_tui_hex_64(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if contains_tui_sensitive_marker(trimmed) {
        return Err("refusing recovery-kit or sensitive key material in identity identifier");
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("identifier must be 64 ASCII hex characters");
    }
    if trimmed.bytes().all(|b| b == b'0') {
        return Err("identifier must not be all-zero");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_tui_identity_label(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("label must be 1..=64 bytes");
    }
    if contains_tui_sensitive_marker(trimmed) {
        return Err("refusing recovery-kit or sensitive key material in label");
    }
    if trimmed.chars().any(srx_proto::is_invisible_or_control) {
        return Err("label contains disallowed control or bidi characters");
    }
    Ok(trimmed.to_owned())
}

fn parse_tui_surface_kind(raw: &str) -> Result<srx_proto::SurfaceKind, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cli" => Ok(srx_proto::SurfaceKind::Cli),
        "tui" => Ok(srx_proto::SurfaceKind::Tui),
        "desktop" | "desktop-gui" => Ok(srx_proto::SurfaceKind::DesktopGui),
        "web" => Ok(srx_proto::SurfaceKind::Web),
        "mobile" => Ok(srx_proto::SurfaceKind::Mobile),
        "tablet" => Ok(srx_proto::SurfaceKind::Tablet),
        "tv" | "tv-kiosk" => Ok(srx_proto::SurfaceKind::TvKiosk),
        _ => Err("surface must be cli|tui|desktop|web|mobile|tablet|tv"),
    }
}

fn parse_ptc_session_id_hex(raw: &str) -> Result<srx_proto::SessionId, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("session_id must be 32 hex characters".to_owned());
    }
    let mut bytes = [0u8; 16];
    let raw_bytes = trimmed.as_bytes();
    for (idx, slot) in bytes.iter_mut().enumerate() {
        let pair = core::str::from_utf8(&raw_bytes[idx * 2..idx * 2 + 2])
            .map_err(|_| "session_id must be ASCII hex".to_owned())?;
        *slot =
            u8::from_str_radix(pair, 16).map_err(|_| "session_id must be valid hex".to_owned())?;
    }
    if bytes == [0u8; 16] {
        return Err("session_id must be non-zero".to_owned());
    }
    Ok(srx_proto::SessionId(bytes))
}

fn resolve_tui_ptc_session_id(
    app: &TuiApp,
    explicit: Option<&str>,
) -> Result<srx_proto::SessionId, String> {
    if let Some(raw) = explicit {
        return parse_ptc_session_id_hex(raw);
    }
    if let Some(ref active) = app.active_chat_session_id
        && let Ok(sid) = parse_ptc_session_id_hex(active)
    {
        return Ok(sid);
    }
    if let Some(sid) = app
        .ptc_trace
        .as_ref()
        .and_then(|vm| vm.rollback_action.as_ref())
        .map(|act| act.session_id)
        .filter(|s| s.0 != [0u8; 16])
    {
        return Ok(sid);
    }
    Err("missing session_id; pass 32-hex session_id".to_owned())
}

fn format_offline_ptc_status(app: &TuiApp) -> String {
    let Some(vm) = app.ptc_trace.as_ref() else {
        return "[ptc] No active Code Mode trace.".to_owned();
    };
    let approval = if vm.can_approve() { "yes" } else { "no" };
    let rollback_paths = vm
        .rollback_action
        .as_ref()
        .map_or(0usize, |act| act.paths.len());
    format!(
        "[ptc] Offline trace: {} steps={} approval_pending={approval} rollback_paths={rollback_paths}",
        vm.status_pill.badge_text,
        vm.steps.len()
    )
}

/// Handles `/ptc <subcmd>` operator controls over Client-plane IPC without losing offline state.
pub(crate) fn handle_ptc_slash_cmd(app: &mut TuiApp, arg: &str, bridge: Option<&DaemonBridge>) {
    const USAGE: &str = "[ptc] Usage: /ptc <status [exec_id]|approve [session_hex]|deny [session_hex]|undo|span <step> [session_hex]|cancel <exec_id> [session_hex]>";
    #[cfg(not(unix))]
    let _ = bridge;

    let parts: Vec<&str> = arg.split_whitespace().collect();
    match parts.as_slice() {
        [] | ["status"] | ["status", _] => {
            let exec_id = match parts.get(1) {
                Some(raw) => match raw.parse::<u64>() {
                    Ok(v) if v != 0 => Some(v),
                    _ => {
                        app.push_chat_line("[ptc] exec_id must be a positive integer.");
                        return;
                    }
                },
                None => None,
            };
            #[cfg(unix)]
            if let Some(b) = bridge {
                match b.ptc_status(&srx_proto::PtcStatusReq { exec_id }) {
                    Ok(rep) => app.push_chat_line(&format!(
                        "[ptc] workers={}/{} ops={} calls={} peak_heap={} B",
                        rep.active_workers,
                        rep.max_workers,
                        rep.vm_ops_used,
                        rep.host_calls_used,
                        rep.peak_heap_bytes
                    )),
                    Err(e) => app.push_chat_line(&format!("[ptc] status failed: {e}")),
                }
                return;
            }
            app.push_chat_line(&format_offline_ptc_status(app));
        }
        ["approve"] | ["approve", _] | ["deny"] | ["deny", _] => {
            let approved = parts[0] == "approve";
            let sid = match resolve_tui_ptc_session_id(app, parts.get(1).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            if !app
                .ptc_trace
                .as_ref()
                .is_some_and(srx_kit::PtcTraceViewModel::can_approve)
            {
                app.push_chat_line("[ptc] No pending Code Mode approval.");
                return;
            }
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected; approval stays pending.");
                    return;
                };
                let Some(req) = app.take_ptc_resume_request(sid, approved) else {
                    app.push_chat_line("[ptc] No pending Code Mode approval.");
                    return;
                };
                match b.ptc_resume(&req) {
                    Ok(rep) => {
                        app.apply_ptc_run_rep(&rep);
                        let badge = app
                            .ptc_trace
                            .as_ref()
                            .map_or("OK", |vm| vm.status_pill.badge_text.as_str());
                        app.push_chat_line(&format!("[ptc] Resume completed: {badge}"));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] resume failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (sid, approved);
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        ["undo"] | ["rollback"] => {
            if !app
                .ptc_trace
                .as_ref()
                .is_some_and(srx_kit::PtcTraceViewModel::can_rollback)
            {
                app.push_chat_line("[ptc] No reversible Code Mode rollback handle.");
                return;
            }
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected; rollback handle kept.");
                    return;
                };
                let Some(req) = app.take_ptc_rollback_request() else {
                    app.push_chat_line("[ptc] No reversible Code Mode rollback handle.");
                    return;
                };
                match b.ptc_rollback(&req) {
                    Ok(rep) => {
                        let count = rep.rolled_back_paths.len();
                        let joined = rep.rolled_back_paths.join(", ");
                        app.push_chat_line(&format!("[ptc] Rolled back {count} path(s): {joined}"));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] rollback failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
        }
        ["span", idx_str] | ["span", idx_str, _] => {
            let Ok(step_index) = idx_str.parse::<u32>() else {
                app.push_chat_line("[ptc] step index must be a non-negative integer.");
                return;
            };
            let sid = match resolve_tui_ptc_session_id(app, parts.get(2).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            let Some(req) = app.build_ptc_read_span_request(sid, step_index) else {
                app.push_chat_line("[ptc] Step has no spilled CAS output slot.");
                return;
            };
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected.");
                    return;
                };
                match b.ptc_read_span(&req) {
                    Ok(rep) => {
                        if let Some(vm) = app.ptc_trace.as_mut() {
                            vm.apply_cas_span(req.slot_id, &rep.data_utf8, !rep.eof);
                        }
                        app.push_chat_line(&format!(
                            "[ptc] Loaded span for step #{step_index} ({} B, eof={}).",
                            rep.data_utf8.len(),
                            rep.eof
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] read-span failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = req;
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        ["cancel", exec_str] | ["cancel", exec_str, _] => {
            let Ok(exec_id) = exec_str.parse::<u64>() else {
                app.push_chat_line("[ptc] exec_id must be a positive integer.");
                return;
            };
            if exec_id == 0 {
                app.push_chat_line("[ptc] exec_id must be a positive integer.");
                return;
            }
            let sid = match resolve_tui_ptc_session_id(app, parts.get(2).copied()) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[ptc] {msg}"));
                    return;
                }
            };
            #[cfg(unix)]
            {
                let Some(b) = bridge else {
                    app.push_chat_line("[ptc] Daemon not connected.");
                    return;
                };
                match b.ptc_cancel(&srx_proto::PtcCancelReq {
                    exec_id,
                    session_id: sid,
                }) {
                    Ok(()) => {
                        app.push_chat_line(&format!("[ptc] Cancelled Code Mode run #{exec_id}."));
                    }
                    Err(e) => app.push_chat_line(&format!("[ptc] cancel failed: {e}")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (exec_id, sid);
                app.push_chat_line("[ptc] Daemon IPC is unavailable on this platform.");
            }
        }
        _ => app.push_chat_line(USAGE),
    }
}

/// Handles `/id <subcmd>` identity management actions with strict validation and `AirgapLocal` guards.
pub(crate) fn handle_identity_slash_cmd(
    app: &mut TuiApp,
    arg: &str,
    bridge: Option<&DaemonBridge>,
) {
    let parts: Vec<&str> = arg.split_whitespace().collect();
    match parts.as_slice() {
        ["add", hex, label] | ["add", hex, label, _] => {
            let node_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let device_label = match validate_tui_identity_label(label) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let surface_kind = if let Some(raw_surface) = parts.get(3) {
                match parse_tui_surface_kind(raw_surface) {
                    Ok(s) => s,
                    Err(msg) => {
                        app.push_chat_line(&format!("[id] {msg}"));
                        return;
                    }
                }
            } else {
                srx_proto::SurfaceKind::DesktopGui
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.add_identity_device(&srx_proto::IdDeviceAddReq {
                node_id_hex,
                device_label,
                surface_kind,
                vault_mask: None,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Enrolled device {} ({}).",
                    sanitize_tui_identity_line(&resp.device.device_label),
                    short_tui_identity_id(&resp.device.node_id_hex)
                )),
                Err(e) => app.push_chat_line(&format!(
                    "[id] add failed: {}",
                    sanitize_tui_identity_line(&e)
                )),
            }
        }
        ["revoke", hex] => {
            let node_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.revoke_identity_device(&srx_proto::IdDeviceRevokeReq {
                node_id_hex,
                reason: Some("revoked-from-tui".to_owned()),
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Revoked device {}.",
                    short_tui_identity_id(&resp.revoked_node_id_hex)
                )),
                Err(e) => app.push_chat_line(&format!(
                    "[id] revoke failed: {}",
                    sanitize_tui_identity_line(&e)
                )),
            }
        }
        ["link-tv", code, label] => {
            let pairing_code = code.trim();
            if pairing_code.is_empty()
                || pairing_code.len() > 64
                || contains_tui_sensitive_marker(pairing_code)
                || pairing_code.chars().any(srx_proto::is_invisible_or_control)
            {
                app.push_chat_line("[id] invalid TV pairing code.");
                return;
            }
            let device_label = match validate_tui_identity_label(label) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.link_identity_tv(&srx_proto::IdLinkTvReq {
                pairing_code: pairing_code.to_owned(),
                device_label,
                tv_node_id_hex: None,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Linked read-only TV {} (vault_mask={}).",
                    short_tui_identity_id(&resp.tv_node_id_hex),
                    resp.vault_mask
                )),
                Err(e) => app.push_chat_line(&format!(
                    "[id] link-tv failed: {}",
                    sanitize_tui_identity_line(&e)
                )),
            }
        }
        ["fed", "revoke", hex] => {
            let attestation_id_hex = match validate_tui_hex_64(hex) {
                Ok(v) => v,
                Err(msg) => {
                    app.push_chat_line(&format!("[id] {msg}"));
                    return;
                }
            };
            let Some(b) = bridge else {
                app.push_chat_line("[id] Daemon not connected.");
                return;
            };
            match b.revoke_identity_federation(&srx_proto::IdFederationRevokeReq {
                attestation_id_hex,
            }) {
                Ok(resp) => app.push_chat_line(&format!(
                    "[id] Revoked federation binding {} (revoked={}).",
                    short_tui_identity_id(&resp.attestation_id_hex),
                    resp.revoked
                )),
                Err(e) => app.push_chat_line(&format!(
                    "[id] fed revoke failed: {}",
                    sanitize_tui_identity_line(&e)
                )),
            }
        }
        ["fed", "bind", ..] => {
            if app.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
                app.push_chat_line("[id] Federation bind blocked under AirgapLocal.");
                return;
            }
            app.push_chat_line("[id] Run `srx id fed bind` with verified JWT and JWKS file paths.");
        }
        _ => {
            app.push_chat_line(
                "[id] Usage: /id [add <hex64> <label> [surface] | revoke <hex64> | link-tv <code> <label> | fed revoke <hex64>]",
            );
        }
    }
}

fn crossterm_key_to_sublime_chord(key: KeyEvent) -> Option<String> {
    let key_name = match key.code {
        KeyCode::Char(c) if !c.is_control() => c.to_ascii_lowercase().to_string(),
        KeyCode::F(n) => format!("f{n}"),
        _ => return None,
    };
    let has_mod = key.modifiers.contains(KeyModifiers::CONTROL)
        || key.modifiers.contains(KeyModifiers::ALT)
        || key.modifiers.contains(KeyModifiers::SUPER);
    if !has_mod && !matches!(key.code, KeyCode::F(_)) {
        return None;
    }
    let mut parts = Vec::new();
    if key.modifiers.contains(KeyModifiers::SUPER) {
        parts.push("primary");
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        parts.push("ctrl");
    }
    if key.modifiers.contains(KeyModifiers::ALT) {
        parts.push("alt");
    }
    if key.modifiers.contains(KeyModifiers::SHIFT) {
        parts.push("shift");
    }
    parts.push(&key_name);
    let chord = parts.join("+");
    if srx_kit::SafetyCapsuleLock::is_reserved_safety_chord(&chord) {
        return None;
    }
    Some(chord)
}

fn select_thread_by_query(app: &mut TuiApp, query: &str) {
    if let Some(exact) = app.threads.iter().find(|t| t.id == query).cloned() {
        app.active_thread_id = Some(exact.id.clone());
        app.push_chat_line(&format!(
            "[thread] active -> {} [{}/{}] {}",
            exact.id, exact.provider, exact.model, exact.title
        ));
        return;
    }
    let matches: Vec<&srx_proto::ThreadRecord> = app
        .threads
        .iter()
        .filter(|t| t.id.starts_with(query))
        .collect();
    match matches.as_slice() {
        [only] => {
            let id = only.id.clone();
            let line = format!(
                "[thread] active -> {} [{}/{}] {}",
                only.id, only.provider, only.model, only.title
            );
            app.active_thread_id = Some(id);
            app.push_chat_line(&line);
        }
        [] => app.push_chat_line(&format!("[thread] no thread matches '{query}'")),
        many => app.push_chat_line(&format!(
            "[thread] ambiguous prefix '{query}' ({} matches)",
            many.len()
        )),
    }
}

fn sync_thread_model_local(app: &mut TuiApp, updated: &srx_proto::ThreadRecord) {
    if let Some(slot) = app.threads.iter_mut().find(|t| t.id == updated.id) {
        slot.provider = updated.provider.clone();
        slot.model = updated.model.clone();
    }
}

fn sync_thread_handoff_local(app: &mut TuiApp, target: &srx_proto::ThreadRecord) {
    if !app.threads.iter().any(|t| t.id == target.id) {
        app.threads.push(target.clone());
    }
    app.active_thread_id = Some(target.id.clone());
}

fn sync_thread_checkpoint_local(app: &mut TuiApp, cp: &srx_proto::ThreadCheckpointRecord) {
    if let Some(slot) = app.threads.iter_mut().find(|t| t.id == cp.thread_id) {
        slot.turn_count = slot.turn_count.max(cp.turn_index);
    }
}

fn format_tui_roam_invite_line(inv: &srx_proto::RoamInviteDto, now_ns: i64) -> String {
    let badge = if inv.revoked_ns.is_some() {
        " [revoked]"
    } else if now_ns > 0 && inv.expires_ns > 0 && now_ns >= inv.expires_ns {
        " [expired]"
    } else if inv.max_uses > 0 && inv.used_count >= inv.max_uses {
        " [exhausted]"
    } else {
        ""
    };
    format!(
        "  {} /r/{} {:?} ({}/{}){badge}",
        inv.invite_id, inv.slug, inv.role, inv.used_count, inv.max_uses
    )
}

#[cfg(unix)]
fn hydrate_tui_roam_from_bridge(app: &mut TuiApp, bridge: &DaemonBridge) {
    if let Ok(resp) = bridge.roam_place_list(&srx_proto::RoamPlaceListReq {
        include_archived: true,
        include_config_things: true,
        limit: 100,
    }) {
        if !resp.places.is_empty() {
            app.roam.workspace.places = resp.places;
            if let Some(pos) = app
                .roam
                .workspace
                .places
                .iter()
                .position(|p| p.place_id == app.roam.workspace.active_place_id)
            {
                app.roam.selected_place_idx = pos;
            } else {
                app.roam.selected_place_idx = 0;
                app.roam.workspace.active_place_id = app.roam.workspace.places[0].place_id.clone();
            }
        }
        app.roam.workspace.things = resp.things;
    }
    if let Ok(items) = bridge.roam_inbox_list() {
        app.roam.workspace.inbox = items;
        if app.roam.selected_inbox_idx >= app.roam.workspace.inbox.len() {
            app.roam.selected_inbox_idx = 0;
        }
    }
    let sid = app
        .active_chat_session_id
        .as_deref()
        .unwrap_or("default")
        .to_owned();
    if let Ok(info) = bridge.roam_steps_info(&srx_proto::RoamStepsInfoReq { session_id: sid }) {
        app.roam.workspace.steps_info = Some(info);
    }
    if let Ok(resp) = bridge.roam_plugin_list() {
        app.roam.plugins = resp.plugins;
        if app.roam.selected_plugin_idx >= app.roam.plugins.len() {
            app.roam.selected_plugin_idx = 0;
        }
    }
    if let Ok(resp) = bridge.roam_docs_read(&srx_proto::RoamDocsReq::default()) {
        let len = resp.docs.len();
        app.roam.docs = Some(resp);
        if app.roam.selected_doc_idx >= len {
            app.roam.selected_doc_idx = 0;
        }
    }
}

fn parse_roam_docs_args(rest: &str) -> (Option<String>, bool, Option<String>) {
    let mut parts = rest.split_whitespace();
    let doc = parts.next().map(str::to_owned);
    let tail = parts.collect::<Vec<_>>().join(" ");
    let trimmed = tail.trim();
    let outline = trimmed == "outline";
    let section = if outline || trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    };
    (doc, outline, section)
}

fn tui_roam_thing_id(place_id: &str, kind: srx_proto::RoamThingKind, title: &str) -> String {
    let clean = |raw: &str, max_len: usize, fallback: &str| -> String {
        let filtered: String = raw
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = filtered.trim_matches('-');
        let mut out = String::new();
        let mut prev_dash = false;
        for ch in trimmed.chars() {
            if ch == '-' {
                if prev_dash {
                    continue;
                }
                prev_dash = true;
            } else {
                prev_dash = false;
            }
            if out.len() >= max_len {
                break;
            }
            out.push(ch);
        }
        let s = out.trim_matches('-');
        if s.is_empty() {
            fallback.to_owned()
        } else {
            s.to_owned()
        }
    };
    let p_slug = clean(place_id, 32, "global");
    let t_slug = clean(title, 48, "item");
    format!("thing-{p_slug}-{}-{t_slug}", kind as u8)
}

fn parse_roam_place_create_args(rest: &str) -> Option<(String, String, bool)> {
    let mut parts = rest.split_whitespace();
    let title = parts.next()?;
    let (parent, isolated) = match (parts.next(), parts.next()) {
        (Some("isolated"), _) => ("global", true),
        (Some(p), Some("isolated")) => (p, true),
        (Some(p), _) => (p, false),
        (None, _) => ("global", false),
    };
    Some((title.to_owned(), parent.to_owned(), isolated))
}

fn parse_roam_place_move_args(rest: &str) -> Option<(String, String, bool)> {
    let mut parts = rest.split_whitespace();
    let pid = parts.next()?;
    let target = parts.next()?;
    let dry_run = parts
        .next()
        .is_some_and(|s| s == "dry-run" || s == "--dry-run");
    Some((pid.to_owned(), target.to_owned(), dry_run))
}

fn parse_roam_inbox_respond_args(
    rest: &str,
) -> Result<(String, Option<srx_proto::RoamRole>, Option<String>), &'static str> {
    let mut parts = rest.split_whitespace();
    let Some(rid) = parts.next() else {
        return Err(
            "[roam] usage: /inbox approve|decline <id> [viewer|participant|editor|admin] [receipt_id]",
        );
    };
    let granted_role = match parts.next() {
        Some(role_str) => match role_str.to_ascii_lowercase().as_str() {
            "viewer" => Some(srx_proto::RoamRole::Viewer),
            "participant" => Some(srx_proto::RoamRole::Participant),
            "editor" => Some(srx_proto::RoamRole::Editor),
            "admin" => Some(srx_proto::RoamRole::Admin),
            _ => return Err("[roam] invalid role (viewer|participant|editor|admin)"),
        },
        None => None,
    };
    let receipt = parts.next().map(str::to_owned);
    Ok((rid.to_owned(), granted_role, receipt))
}

fn parse_roam_place_prefix(rest: &str) -> (Option<String>, String) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.first().copied() {
        Some(tok) if tok.starts_with("place:") => {
            let pid = tok.strip_prefix("place:").unwrap_or("");
            let opt = if pid.is_empty() {
                None
            } else {
                Some(pid.to_owned())
            };
            (opt, tokens[1..].join(" "))
        }
        _ => (None, tokens.join(" ")),
    }
}

fn parse_roam_invite_create_args(
    role_arg: Option<&str>,
    place_arg: Option<&str>,
) -> Result<(srx_proto::RoamRole, String), &'static str> {
    let role = match role_arg.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("participant") => srx_proto::RoamRole::Participant,
        Some("viewer") => srx_proto::RoamRole::Viewer,
        Some("editor") => srx_proto::RoamRole::Editor,
        Some("admin") => return Err("[roam] invite links cannot grant Admin directly"),
        Some(_) => return Err("[roam] invalid invite role (viewer|participant|editor)"),
    };
    let place = place_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global")
        .to_owned();
    Ok((role, place))
}

fn parse_roam_thing_create_args(
    kind_s: &str,
    mode_s: &str,
) -> Result<(srx_proto::RoamThingKind, srx_proto::RoamInheritMode), &'static str> {
    let kind = match kind_s.trim().to_ascii_lowercase().as_str() {
        "document" => srx_proto::RoamThingKind::Document,
        "canvas" => srx_proto::RoamThingKind::Canvas,
        "widget" => srx_proto::RoamThingKind::Widget,
        "instructions" => srx_proto::RoamThingKind::Instructions,
        "session_defaults" | "session-defaults" => srx_proto::RoamThingKind::SessionDefaults,
        "coding_tools" | "coding-tools" => srx_proto::RoamThingKind::CodingTools,
        "provider" => srx_proto::RoamThingKind::Provider,
        "ssh_host" | "ssh-host" => srx_proto::RoamThingKind::SshHost,
        "mcp_server" | "mcp-server" => srx_proto::RoamThingKind::McpServer,
        "a2a_policy" | "a2a-policy" => srx_proto::RoamThingKind::A2aPolicy,
        _ => {
            return Err(
                "[roam] invalid thing kind (document|canvas|widget|instructions|session_defaults|coding_tools|provider|ssh_host|mcp_server|a2a_policy)",
            );
        }
    };
    let inherit_mode = match mode_s.trim().to_ascii_lowercase().as_str() {
        "inherit" => srx_proto::RoamInheritMode::Inherit,
        "override" | "override_here" | "override-here" => srx_proto::RoamInheritMode::OverrideHere,
        "disable" | "disable_here" | "disable-here" => srx_proto::RoamInheritMode::DisableHere,
        _ => return Err("[roam] invalid inherit mode (inherit|override|disable)"),
    };
    Ok((kind, inherit_mode))
}

fn validate_tui_slug(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!("{label} must be 1..=64 ASCII [a-z0-9_-] bytes"));
    }
    Ok(trimmed.to_owned())
}

fn validate_tui_hex_exact(raw: &str, expected_len: usize, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != expected_len || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly {expected_len} hex chars"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn split_optional_pipe_json(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(" | ") {
        Some((primary, secondary)) => {
            let sec = secondary.trim();
            (primary.trim(), (!sec.is_empty()).then_some(sec))
        }
        None => (raw.trim(), None),
    }
}

fn validate_tui_json_doc(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.len() > 65_536 {
        return Err(format!("{label} exceeds 65536 bytes"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(format!("{label} contains control or invisible characters"));
    }
    let _: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("{label} invalid JSON: {e}"))?;
    Ok(trimmed.to_owned())
}

fn upsert_space_summary(app: &mut TuiApp, summary: srx_proto::SpaceSummaryDto) {
    if let Some(existing) = app
        .active_spaces
        .iter_mut()
        .find(|s| s.space_id == summary.space_id)
    {
        *existing = summary;
    } else {
        app.active_spaces.push(summary);
    }
}

fn format_viewport_state(state: &srx_proto::ViewportTakeoverStateDto) -> String {
    match state {
        srx_proto::ViewportTakeoverStateDto::AgentActive => "AgentActive".to_owned(),
        srx_proto::ViewportTakeoverStateDto::HumanTakeoverRequested {
            requested_ns,
            expires_ns,
        } => format!("HumanTakeoverRequested(req={requested_ns},exp={expires_ns})"),
        srx_proto::ViewportTakeoverStateDto::HumanTakeoverActive => {
            "HumanTakeoverActive".to_owned()
        }
        srx_proto::ViewportTakeoverStateDto::Closed => "Closed".to_owned(),
    }
}

fn push_spaces_usage(app: &mut TuiApp) {
    app.push_chat_line(
        "[spaces] usage: list [limit] | create <id> <genesis_json> [| <header_json>] | append <id> <node_json> [| <header_json>] | sync <id> [h1,h2] | rotate <id> <node_json> [| <header_json>] | grant <id> <node_json> | remove <id> <node_json> [| <header_json>] | confirm-edit <id> <req_hex32> <digest_hex64> <patch_hex64> [actor]",
    );
}

fn push_viewport_usage(app: &mut TuiApp) {
    app.push_chat_line(
        "[viewport] usage: status | open <id> <url> [w] [h] | pull <id> | input <id> <kind> <payload> | takeover <id> [request|accept] | resume <id> | close <id>",
    );
}

/// Dispatches `/spaces` (`/space`) slash commands against `srxd` (`ADR-0036`, `0x0DC0..=0x0DC7`).
pub(crate) fn handle_spaces_slash_cmd(app: &mut TuiApp, arg: &str, bridge: Option<&DaemonBridge>) {
    let trimmed = arg.trim();
    if trimmed == "help" {
        push_spaces_usage(app);
        return;
    }
    #[cfg(not(unix))]
    {
        let _ = bridge;
        app.push_chat_line("[spaces] Daemon not connected (start srxd with --state-dir).");
    }
    #[cfg(unix)]
    {
        let Some(b) = bridge else {
            app.push_chat_line("[spaces] Daemon not connected (start srxd with --state-dir).");
            return;
        };
        let (sub, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((s, r)) => (s, r.trim()),
            None => (trimmed, ""),
        };
        match sub {
            "" | "list" => {
                let limit = if rest.is_empty() {
                    Some(128)
                } else {
                    match rest.parse::<usize>() {
                        Ok(n) if n > 0 && n <= srx_proto::MAX_SPACE_LIST_LIMIT => Some(n),
                        _ => {
                            app.push_chat_line(&format!(
                                "[spaces] limit must be 1..={}",
                                srx_proto::MAX_SPACE_LIST_LIMIT
                            ));
                            return;
                        }
                    }
                };
                match b.space_list(&srx_proto::SpaceListReq { limit }) {
                    Ok(resp) => {
                        app.active_spaces = resp.spaces.clone();
                        app.push_chat_line(&format!("[spaces] count={}", resp.spaces.len()));
                        for s in &resp.spaces {
                            let sid = crate::app::sanitize_terminal_text(&s.space_id);
                            app.push_chat_line(&format!(
                                "[spaces] {sid} epoch={} members={} revoked={} heads={}",
                                s.current_epoch, s.member_count, s.revoked_count, s.head_count
                            ));
                        }
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] list failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "create" => {
                let Some((id_raw, payload_raw)) = rest.split_once(char::is_whitespace) else {
                    push_spaces_usage(app);
                    return;
                };
                let space_id = match validate_tui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let (gen_raw, hdr_raw) = split_optional_pipe_json(payload_raw);
                let genesis_node_json = match validate_tui_json_doc(gen_raw, "genesis_node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let epoch_header_json = match hdr_raw
                    .map(|h| validate_tui_json_doc(h, "epoch_header_json"))
                    .transpose()
                {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                match b.space_create(&srx_proto::SpaceCreateReq {
                    space_id,
                    genesis_node_json,
                    epoch_header_json,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(s) => {
                        let sid = crate::app::sanitize_terminal_text(&s.space_id);
                        let line = format!(
                            "[spaces] created {sid} epoch={} members={}",
                            s.current_epoch, s.member_count
                        );
                        upsert_space_summary(app, s);
                        app.push_chat_line(&line);
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] create failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "append" | "rotate" | "remove" => {
                let Some((id_raw, payload_raw)) = rest.split_once(char::is_whitespace) else {
                    push_spaces_usage(app);
                    return;
                };
                let space_id = match validate_tui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let (node_raw, hdr_raw) = split_optional_pipe_json(payload_raw);
                let node_json = match validate_tui_json_doc(node_raw, "node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let epoch_header_json = match hdr_raw
                    .map(|h| validate_tui_json_doc(h, "epoch_header_json"))
                    .transpose()
                {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let res = match sub {
                    "append" => b.space_dag_append(&srx_proto::SpaceDagAppendReq {
                        space_id,
                        node_json,
                        epoch_header_json,
                        actor_role: Some("Operator".to_owned()),
                        surface_kind: Some(srx_proto::SurfaceKind::Tui),
                    }),
                    "rotate" => b.space_rotate_epoch(&srx_proto::SpaceRotateEpochReq {
                        space_id,
                        node_json,
                        epoch_header_json,
                        actor_role: Some("Operator".to_owned()),
                        surface_kind: Some(srx_proto::SurfaceKind::Tui),
                    }),
                    _ => b.space_member_remove(&srx_proto::SpaceMemberRemoveReq {
                        space_id,
                        node_json,
                        epoch_header_json,
                        actor_role: Some("Operator".to_owned()),
                        surface_kind: Some(srx_proto::SurfaceKind::Tui),
                    }),
                };
                match res {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.summary.space_id);
                        let h12 = crate::app::sanitize_terminal_text(
                            &resp.node_hash_hex[..resp.node_hash_hex.len().min(12)],
                        );
                        let line = match sub {
                            "append" => format!(
                                "[spaces] appended {sid} node={h12} epoch={}",
                                resp.summary.current_epoch
                            ),
                            "rotate" => format!(
                                "[spaces] rotated {sid} node={h12} epoch={}",
                                resp.summary.current_epoch
                            ),
                            _ => format!(
                                "[spaces] removed {sid} node={h12} epoch={} revoked={}",
                                resp.summary.current_epoch, resp.summary.revoked_count
                            ),
                        };
                        upsert_space_summary(app, resp.summary);
                        app.push_chat_line(&line);
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] {sub} failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "grant" => {
                let Some((id_raw, node_raw)) = rest.split_once(char::is_whitespace) else {
                    push_spaces_usage(app);
                    return;
                };
                let space_id = match validate_tui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let node_json = match validate_tui_json_doc(node_raw, "node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                match b.space_role_grant(&srx_proto::SpaceRoleGrantReq {
                    space_id,
                    node_json,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.summary.space_id);
                        let h12 = crate::app::sanitize_terminal_text(
                            &resp.node_hash_hex[..resp.node_hash_hex.len().min(12)],
                        );
                        let line = format!(
                            "[spaces] granted {sid} node={h12} members={}",
                            resp.summary.member_count
                        );
                        upsert_space_summary(app, resp.summary);
                        app.push_chat_line(&line);
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] grant failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "sync" => {
                let mut it = rest.split_whitespace();
                let Some(id_raw) = it.next() else {
                    push_spaces_usage(app);
                    return;
                };
                let space_id = match validate_tui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let mut known_node_hashes_hex = Vec::new();
                if let Some(csv) = it.next() {
                    for tok in csv.split(',').filter(|s| !s.trim().is_empty()) {
                        match validate_tui_hex_exact(tok, 64, "known_hash") {
                            Ok(h) => known_node_hashes_hex.push(h),
                            Err(msg) => {
                                app.push_chat_line(&format!("[spaces] {msg}"));
                                return;
                            }
                        }
                    }
                }
                match b.space_dag_sync(&srx_proto::SpaceDagSyncReq {
                    space_id,
                    known_node_hashes_hex,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.space_id);
                        app.push_chat_line(&format!(
                            "[spaces] sync {sid} epoch={} missing={} has_header={}",
                            resp.current_epoch,
                            resp.missing_nodes_json.len(),
                            resp.current_epoch_header_json.is_some()
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] sync failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "confirm-edit" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 4 || parts.len() > 5 {
                    push_spaces_usage(app);
                    return;
                }
                let space_id = match validate_tui_slug(parts[0], "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let request_id_hex = match validate_tui_hex_exact(parts[1], 32, "request_id_hex") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[spaces] {msg}"));
                        return;
                    }
                };
                let action_digest_hex =
                    match validate_tui_hex_exact(parts[2], 64, "action_digest_hex") {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[spaces] {msg}"));
                            return;
                        }
                    };
                let edited_patch_sha256_hex =
                    match validate_tui_hex_exact(parts[3], 64, "edited_patch_sha256_hex") {
                        Ok(v) => v,
                        Err(msg) => {
                            app.push_chat_line(&format!("[spaces] {msg}"));
                            return;
                        }
                    };
                let actor = parts.get(4).copied().unwrap_or("srx-tui").to_owned();
                if actor.len() > 64
                    || actor
                        .chars()
                        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
                {
                    app.push_chat_line("[spaces] actor must be <=64 clean chars");
                    return;
                }
                match b.space_approval_edit_confirm(&srx_proto::SpaceApprovalEditConfirmReq {
                    space_id,
                    request_id_hex,
                    action_digest_hex,
                    edited_patch_sha256_hex,
                    actor,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.space_id);
                        let req12 = crate::app::sanitize_terminal_text(
                            &resp.request_id_hex[..resp.request_id_hex.len().min(12)],
                        );
                        let seq = resp
                            .audit_seq
                            .map_or_else(|| "none".to_owned(), |v| v.to_string());
                        app.push_chat_line(&format!(
                            "[spaces] edit-confirmed {sid} req={req12} accepted={} audit_seq={seq}",
                            resp.accepted
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[spaces] confirm-edit failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            _ => push_spaces_usage(app),
        }
    }
}

/// Dispatches `/viewport` slash commands against `srxd` (`ADR-0037`, `0x0DA0..=0x0DA5`).
pub(crate) fn handle_viewport_slash_cmd(
    app: &mut TuiApp,
    arg: &str,
    bridge: Option<&DaemonBridge>,
) {
    let trimmed = arg.trim();
    if trimmed == "help" {
        push_viewport_usage(app);
        return;
    }
    if trimmed == "status" || (trimmed.is_empty() && app.active_viewport.is_some()) {
        match &app.active_viewport {
            Some(v) => {
                let sid = crate::app::sanitize_terminal_text(&v.session_id);
                let origin = crate::app::sanitize_terminal_text(&v.origin);
                let st = format_viewport_state(&v.state);
                app.push_chat_line(&format!(
                    "[viewport] active {sid} tier={} origin={origin} {}x{} seq={} state={st} tiles={} bytes={}",
                    v.tier.as_cedar_str(),
                    v.width,
                    v.height,
                    v.frame_seq,
                    app.active_viewport_tiles,
                    app.active_viewport_bytes
                ));
            }
            None => app.push_chat_line("[viewport] no active viewport session"),
        }
        return;
    }
    #[cfg(not(unix))]
    {
        let _ = bridge;
        app.push_chat_line("[viewport] Daemon not connected (start srxd with --state-dir).");
    }
    #[cfg(unix)]
    {
        let Some(b) = bridge else {
            app.push_chat_line("[viewport] Daemon not connected (start srxd with --state-dir).");
            return;
        };
        let (sub, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((s, r)) => (s, r.trim()),
            None => (trimmed, ""),
        };
        match sub {
            "open" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 2 || parts.len() > 4 {
                    push_viewport_usage(app);
                    return;
                }
                let session_id = match validate_tui_slug(parts[0], "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                let url = parts[1].trim();
                if url.is_empty()
                    || url.len() > 2048
                    || url
                        .chars()
                        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
                {
                    app.push_chat_line(
                        "[viewport] url must be 1..=2048 clean chars without control/invisible codepoints",
                    );
                    return;
                }
                let width = match parts.get(2) {
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(w) if (1..=4096).contains(&w) => Some(w),
                        _ => {
                            app.push_chat_line("[viewport] width must be 1..=4096");
                            return;
                        }
                    },
                    None => None,
                };
                let height = match parts.get(3) {
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(h) if (1..=4096).contains(&h) => Some(h),
                        _ => {
                            app.push_chat_line("[viewport] height must be 1..=4096");
                            return;
                        }
                    },
                    None => None,
                };
                match b.viewport_open(&srx_proto::ViewportSessionOpenReq {
                    session_id,
                    url: url.to_owned(),
                    width,
                    height,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(dto) => {
                        let sid = crate::app::sanitize_terminal_text(&dto.session_id);
                        let origin = crate::app::sanitize_terminal_text(&dto.origin);
                        let st = format_viewport_state(&dto.state);
                        app.push_chat_line(&format!(
                            "[viewport] opened {sid} tier={} origin={origin} {}x{} state={st}",
                            dto.tier.as_cedar_str(),
                            dto.width,
                            dto.height
                        ));
                        app.active_viewport_tiles = 0;
                        app.active_viewport_bytes = 0;
                        app.active_viewport = Some(dto);
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] open failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "pull" => {
                let session_id = match validate_tui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                match b.viewport_frame_pull(&srx_proto::ViewportFramePullReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.session.session_id);
                        let tiles = resp.tiles.len();
                        let png_len = resp.png_bytes.as_ref().map_or(0, Vec::len);
                        app.active_viewport_tiles = tiles;
                        app.active_viewport_bytes = resp.byte_len;
                        app.active_viewport = Some(resp.session.clone());
                        app.push_chat_line(&format!(
                            "[viewport] pull {sid} seq={} rects={} bytes={} tiles={tiles} png={png_len}",
                            resp.session.frame_seq, resp.dirty_rect_count, resp.byte_len
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] pull failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "input" => {
                let Some((id_raw, after_id)) = rest.split_once(char::is_whitespace) else {
                    push_viewport_usage(app);
                    return;
                };
                let (kind_raw, payload_raw) = match after_id.trim().split_once(char::is_whitespace)
                {
                    Some((k, p)) => (k, p.trim()),
                    None => (after_id.trim(), "{}"),
                };
                let session_id = match validate_tui_slug(id_raw, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                let kind_norm = kind_raw.trim().to_ascii_lowercase();
                if !matches!(
                    kind_norm.as_str(),
                    "click" | "move" | "type" | "text" | "key" | "scroll" | "pinch"
                ) {
                    app.push_chat_line(
                        "[viewport] kind must be click|move|type|text|key|scroll|pinch",
                    );
                    return;
                }
                if payload_raw.len() > srx_proto::MAX_VIEWPORT_INPUT_PAYLOAD_BYTES
                    || payload_raw
                        .chars()
                        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
                {
                    app.push_chat_line(
                        "[viewport] payload exceeds 4 KiB or contains control/invisible chars",
                    );
                    return;
                }
                match b.viewport_input_send(&srx_proto::ViewportInputSendReq {
                    session_id,
                    kind: kind_norm,
                    payload_json: payload_raw.to_owned(),
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.session.session_id);
                        let st = format_viewport_state(&resp.session.state);
                        let k = crate::app::sanitize_terminal_text(&resp.accepted_kind);
                        app.active_viewport = Some(resp.session);
                        app.push_chat_line(&format!("[viewport] input {sid} kind={k} state={st}"));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] input failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "takeover" => {
                let mut it = rest.split_whitespace();
                let Some(id_raw) = it.next() else {
                    push_viewport_usage(app);
                    return;
                };
                let session_id = match validate_tui_slug(id_raw, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                let accept = match it.next() {
                    None | Some("request") => false,
                    Some("accept") => true,
                    Some(_) => {
                        app.push_chat_line("[viewport] takeover mode must be request or accept");
                        return;
                    }
                };
                match b.viewport_takeover_request(&srx_proto::ViewportTakeoverReq {
                    session_id,
                    accept,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(dto) => {
                        let sid = crate::app::sanitize_terminal_text(&dto.session_id);
                        let st = format_viewport_state(&dto.state);
                        app.active_viewport = Some(dto);
                        app.push_chat_line(&format!("[viewport] takeover {sid} state={st}"));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] takeover failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "resume" => {
                let session_id = match validate_tui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                match b.viewport_takeover_resume(&srx_proto::ViewportTakeoverResumeReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(dto) => {
                        let sid = crate::app::sanitize_terminal_text(&dto.session_id);
                        let st = format_viewport_state(&dto.state);
                        app.active_viewport = Some(dto);
                        app.push_chat_line(&format!("[viewport] resumed {sid} state={st}"));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] resume failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            "close" => {
                let session_id = match validate_tui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        app.push_chat_line(&format!("[viewport] {msg}"));
                        return;
                    }
                };
                match b.viewport_close(&srx_proto::ViewportSessionCloseReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::Tui),
                }) {
                    Ok(resp) => {
                        let sid = crate::app::sanitize_terminal_text(&resp.session_id);
                        if app
                            .active_viewport
                            .as_ref()
                            .is_some_and(|v| v.session_id == resp.session_id)
                        {
                            app.active_viewport = None;
                            app.active_viewport_tiles = 0;
                            app.active_viewport_bytes = 0;
                        }
                        app.push_chat_line(&format!(
                            "[viewport] closed {sid} closed={}",
                            resp.closed
                        ));
                    }
                    Err(e) => app.push_chat_line(&format!(
                        "[viewport] close failed: {}",
                        crate::app::sanitize_terminal_text(&e)
                    )),
                }
            }
            _ => push_viewport_usage(app),
        }
    }
}

#[cfg(test)]
mod sublime_runtime_tests {
    use super::*;

    #[test]
    fn turn_write_seen_detects_any_change_in_the_stream_file() {
        use std::time::{Duration, SystemTime};
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = t0 + Duration::from_millis(1);
        assert!(turn_write_seen(None, Some((t0, 5)))); // file appeared
        assert!(turn_write_seen(Some((t0, 5)), None)); // file vanished
        assert!(turn_write_seen(Some((t0, 5)), Some((t1, 5)))); // later write, same length
        assert!(turn_write_seen(Some((t0, 5)), Some((t0, 9)))); // same time, new length
        // Identical time and length (coarse clock): the final reply shows the text.
        assert!(!turn_write_seen(Some((t0, 5)), Some((t0, 5))));
        assert!(!turn_write_seen(None, None));
    }

    #[test]
    fn unshown_suffix_keeps_a_note_the_stream_did_not_show() {
        // Stream held tool-call text before the answer; the final adds a note.
        assert_eq!(
            unshown_suffix("[call] ans.", "ans. Patch applied."),
            " Patch applied."
        );
        assert_eq!(
            unshown_suffix("ans.", "ans. Restore saved."),
            " Restore saved."
        );
        assert_eq!(unshown_suffix("ans.", "ans."), "");
        assert_eq!(unshown_suffix("[call]", "Apply failed."), "Apply failed.");
    }

    #[test]
    fn tui_editor_hot_exit_persists_dirty_and_restores_round_trip() {
        let dir = std::env::temp_dir().join(format!("srx-tui-rt-hotexit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut ed = crate::editor::TuiEditorState::open_text("note.txt", "hello");
        assert!(ed.insert_char('!').is_ok());
        assert!(ed.dirty);
        assert!(persist_tui_editor_hot_exit(
            &ed,
            &dir,
            "tui-editor:test",
            1_700_000_000_000,
            None
        ));
        assert!(dir.join("manifest.bin").exists());
        let mut fresh = crate::editor::TuiEditorState::new_scratch();
        assert!(fresh.restore_hot_exit(&dir, 1_700_000_000).unwrap_or(false));
        assert_eq!(fresh.rel_path, "note.txt");
        assert_eq!(fresh.text(), "!hello");
        // Restore keeps the CAS base hash the draft was saved with, not the
        // hash of the dirty delta, so a later save detects real on-disk drift.
        assert_eq!(
            fresh.session.expected_blake3, ed.session.expected_blake3,
            "restore must preserve the saved base_blake3 baseline"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_editor_hot_exit_clean_buffer_clears_stale_journal() {
        let dir =
            std::env::temp_dir().join(format!("srx-tui-rt-hotexit-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut dirty = crate::editor::TuiEditorState::open_text("old.txt", "x");
        assert!(dirty.insert_char('y').is_ok());
        assert!(persist_tui_editor_hot_exit(
            &dirty,
            &dir,
            "tui-editor:test",
            1_700_000_000_000,
            None
        ));
        assert!(dir.join("manifest.bin").exists());
        let clean = crate::editor::TuiEditorState::open_text("note.txt", "clean");
        assert!(!clean.dirty);
        let seen = read_tui_editor_journal(&dir);
        // An app that did not see this journal at start must not delete it.
        for other in [None, Some(b"older draft".as_slice())] {
            assert!(persist_tui_editor_hot_exit(
                &clean,
                &dir,
                "tui-editor:test",
                1_700_000_000_001,
                other
            ));
            assert!(dir.join("manifest.bin").exists());
        }
        assert!(persist_tui_editor_hot_exit(
            &clean,
            &dir,
            "tui-editor:test",
            1_700_000_000_001,
            seen.as_deref()
        ));
        assert!(!dir.join("manifest.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_editor_hot_exit_preserves_other_sessions_in_both_quit_orders() {
        use crate::editor::TuiEditorState;
        let dir = std::env::temp_dir().join(format!("srx-tui-drafts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let profile = "tui-editor:test";
        for names in [["a.txt", "b.txt"], ["b.txt", "a.txt"]] {
            for name in names {
                let mut editor = TuiEditorState::open_text(name, name);
                assert!(editor.insert_char('!').is_ok());
                assert!(persist_tui_editor_hot_exit(
                    &editor, &dir, profile, 1000, None
                ));
            }
            for name in names {
                let seen = read_tui_editor_journal(&dir);
                let mut restored = TuiEditorState::new_scratch();
                assert!(restored.restore_hot_exit(&dir, 2).unwrap_or(false));
                assert_eq!(restored.rel_path, name);
                assert_eq!(restored.text(), format!("!{name}"));
                restored.dirty = false;
                assert!(persist_tui_editor_hot_exit(
                    &restored,
                    &dir,
                    profile,
                    2000,
                    seen.as_deref()
                ));
            }
            assert!(!dir.join("manifest.bin").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_editor_hot_exit_dir_isolates_workspaces() {
        let state = std::env::temp_dir().join("srx-tui-rt-state");
        let a = std::env::temp_dir().join(format!("srx-ws-a-{}", std::process::id()));
        let b = std::env::temp_dir().join(format!("srx-ws-b-{}", std::process::id()));
        std::fs::create_dir_all(&a).unwrap_or_else(|e| panic!("mkdir a: {e}"));
        std::fs::create_dir_all(&b).unwrap_or_else(|e| panic!("mkdir b: {e}"));
        let da = tui_editor_hot_exit_dir(&state, Some(&a));
        let db = tui_editor_hot_exit_dir(&state, Some(&b));
        assert_ne!(da, db);
        assert!(da.starts_with(state.join("hotexit").join("tui-editor")));
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn parse_marketplace_slash_arg_handles_multitap_and_shards() {
        assert_eq!(
            parse_marketplace_slash_arg("shards"),
            MarketplaceSlashAction::ListShards { tap: None }
        );
        assert_eq!(
            parse_marketplace_slash_arg("shards tap:shulni"),
            MarketplaceSlashAction::ListShards {
                tap: Some("shulni".to_owned())
            }
        );
        assert_eq!(
            parse_marketplace_slash_arg("tap:prangri shards"),
            MarketplaceSlashAction::ListShards {
                tap: Some("prangri".to_owned())
            }
        );
        assert_eq!(
            parse_marketplace_slash_arg("tap:shulni shard:themes-p0 facet:theme all dark"),
            MarketplaceSlashAction::Search(srx_proto::MarketSearchReq {
                query: "dark".to_owned(),
                tap: Some("shulni".to_owned()),
                shard_id: Some("themes-p0".to_owned()),
                facet: Some("theme".to_owned()),
                class: None,
                limit: Some(16),
                include_tombstone: true,
            })
        );
        assert_eq!(
            parse_marketplace_slash_arg(""),
            MarketplaceSlashAction::Search(srx_proto::MarketSearchReq {
                limit: Some(16),
                ..srx_proto::MarketSearchReq::default()
            })
        );
    }

    #[test]
    fn bracketed_paste_emits_dec_2004_enable_and_disable() {
        let mut on = Vec::new();
        assert!(apply_bracketed_paste(&mut on, true));
        assert_eq!(on, b"\x1b[?2004h");
        let mut off = Vec::new();
        assert!(apply_bracketed_paste(&mut off, false));
        assert_eq!(off, b"\x1b[?2004l");
    }

    #[test]
    fn paste_routes_multiline_into_chat_composer_without_submit() {
        let mut app = TuiApp::new();
        handle_paste_event(&mut app, "one\ntwo\nthree");
        assert_eq!(app.composer.buffer, "one\ntwo\nthree");
        assert!(!app.editor.text().contains("one"));
    }

    #[test]
    fn paste_keeps_line_breaks_sent_as_carriage_returns() {
        for raw in ["one\rtwo\rthree", "one\r\ntwo\r\nthree"] {
            let mut app = TuiApp::new();
            handle_paste_event(&mut app, raw);
            assert_eq!(app.composer.buffer, "one\ntwo\nthree");
        }
    }

    #[test]
    fn paste_routes_into_editor_when_editor_pane_focused() {
        let mut app = TuiApp::new();
        app.active_pane = crate::app::TuiPane::Editor;
        assert!(app.composer.buffer.is_empty());
        handle_paste_event(&mut app, "pasted-into-editor");
        assert!(
            app.editor.text().contains("pasted-into-editor"),
            "editor text was {:?}",
            app.editor.text()
        );
        assert!(app.composer.buffer.is_empty());
    }

    #[test]
    fn paste_routes_into_picker_query_not_composer() {
        let mut app = TuiApp::new();
        app.picker = Some(crate::opencode::PickerModal::open(
            crate::opencode::PickerKind::CommandPalette,
            &app.sessions,
        ));
        handle_paste_event(&mut app, "theme");
        let query = app
            .picker
            .as_ref()
            .map(|p| p.query.clone())
            .unwrap_or_default();
        assert!(query.contains("theme"), "picker query was {query:?}");
        assert!(app.composer.buffer.is_empty());
    }

    #[test]
    fn paste_routes_into_outliner_block_when_active() {
        let mut app = TuiApp::new();
        app.outliner
            .load_document_from_disk("notes/a.md", "- seed\n");
        app.outliner.active = true;
        app.outliner.editing_mode = true;
        handle_paste_event(&mut app, "alpha\nbeta");
        assert!(
            app.outliner.source_text.contains("alpha") && app.outliner.source_text.contains("beta"),
            "outliner text was {:?}",
            app.outliner.source_text
        );
        assert!(app.composer.buffer.is_empty());
    }

    #[test]
    fn kkp_attach_detach_esc_timeout_and_editor_tab_isolation() {
        assert_eq!(resolve_esc_timeout(0), Duration::from_millis(0));
        assert_eq!(
            resolve_esc_timeout(crate::editor::DEFAULT_ESC_TIMEOUT_MS),
            Duration::from_millis(50)
        );
        let mut buf = Vec::new();
        assert!(apply_kkp_attach(&mut buf, true));
        assert!(apply_kkp_attach(&mut buf, false));
        assert!(!buf.is_empty());

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        // Tab stays inside Editor and inserts literal '\t' instead of cycling pane.
        assert_eq!(app.active_pane, crate::app::TuiPane::Editor);
        assert_eq!(app.editor.text(), "\t");

        // Shift+Tab (BackTab) exits Editor focus to the next pane.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert_ne!(app.active_pane, crate::app::TuiPane::Editor);
    }

    #[test]
    fn thread_provider_filter_defaults_to_all_and_persists_via_slash_command() {
        let mut app = TuiApp::new();
        assert_eq!(app.thread_provider_filter, "all");
        let ctx = PathRedactionContext::default();
        let _ = dispatch_submitted_line(&mut app, "/thread filter codex", &ctx, None, None);
        assert_eq!(app.thread_provider_filter, "codex");
        let _ = dispatch_submitted_line(&mut app, "/thread filter all", &ctx, None, None);
        assert_eq!(app.thread_provider_filter, "all");
    }

    #[test]
    fn composer_cap_matches_inline_prompt_ceiling() {
        // The composer accepts up to the daemon inline prompt ceiling, not a 4 KiB stub.
        assert_eq!(
            MAX_COMPOSER_BUF_BYTES,
            srx_proto::CHAT_INLINE_PROMPT_MAX_BYTES
        );
        assert_eq!(MAX_COMPOSER_BUF_BYTES, 48 * 1024);
    }

    #[test]
    fn composer_refuses_overflowing_paste_and_keeps_text() {
        let mut c = crate::app::ComposerState::default();
        c.buffer.push_str("hello");
        // A paste that would overflow is refused whole; the current text stays.
        assert!(!c.insert_pasted_text("world!!", 8));
        assert_eq!(c.buffer, "hello");
        // A paste that fits is accepted whole.
        assert!(c.insert_pasted_text("xyz", 8));
        assert_eq!(c.buffer, "helloxyz");
    }

    #[test]
    fn paste_above_the_old_4k_cap_now_fits_whole() {
        let mut app = TuiApp::new();
        let text = "b".repeat(4097);
        handle_paste_event(&mut app, &text);
        // The old 4 KiB cap cut this to 4096; the new cap keeps all 4097 bytes.
        assert_eq!(app.composer.buffer.len(), 4097);
    }

    #[test]
    fn oversize_paste_warns_and_keeps_composer_unchanged() {
        let mut app = TuiApp::new();
        let big = "a".repeat(MAX_COMPOSER_BUF_BYTES + 1);
        handle_paste_event(&mut app, &big);
        assert!(app.composer.buffer.is_empty());
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[composer] paste of"))
        );
    }

    #[test]
    fn typing_at_the_cap_warns_once_and_rearms_after_backspace() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.composer.buffer = "x".repeat(MAX_COMPOSER_BUF_BYTES);
        let warns = |a: &TuiApp| {
            a.chat_lines
                .iter()
                .filter(|l| l.contains("[composer] limit reached"))
                .count()
        };
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.composer.buffer.len(), MAX_COMPOSER_BUF_BYTES);
        assert_eq!(warns(&app), 1);
        // A second over-cap key does not spam a second warning.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(warns(&app), 1);
        // Backspace makes room and re-arms the warning.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        app.composer.buffer = "x".repeat(MAX_COMPOSER_BUF_BYTES);
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(warns(&app), 2);
    }

    #[test]
    fn message_over_the_escaped_send_budget_is_kept_not_sent() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        // Quotes double under JSON escaping, so 48 KiB of quotes exceeds the 64 KiB frame.
        let quotes = "\"".repeat(MAX_COMPOSER_BUF_BYTES);
        let _ = dispatch_submitted_line(&mut app, &quotes, &ctx, None, None);
        assert_eq!(app.composer.buffer, quotes);
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("over the 64 KiB send limit"))
        );
        assert!(!app.chat_lines.iter().any(|l| l.starts_with("> \"")));
    }

    #[test]
    fn normal_max_size_message_passes_the_send_budget() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let text = "a".repeat(MAX_COMPOSER_BUF_BYTES);
        let _ = dispatch_submitted_line(&mut app, &text, &ctx, None, None);
        assert!(
            !app.chat_lines
                .iter()
                .any(|l| l.contains("over the 64 KiB send limit"))
        );
        assert!(app.chat_lines.iter().any(|l| l.starts_with("> a")));
    }

    #[test]
    fn slash_plan_over_the_send_budget_is_kept_not_sent() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let mode_before = app.active_mode.clone();
        // Quotes double under JSON escaping, so 48 KiB of quotes exceeds the 64 KiB frame.
        let line = format!("/plan {}", "\"".repeat(MAX_COMPOSER_BUF_BYTES));
        let _ = dispatch_submitted_line(&mut app, &line, &ctx, None, None);
        assert!(
            app.composer.buffer == line,
            "oversize /plan line must stay in the composer; composer holds {} of {} bytes",
            app.composer.buffer.len(),
            line.len()
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("over the 64 KiB send limit"))
        );
        assert!(!app.chat_lines.iter().any(|l| l.starts_with("> /plan")));
        assert_eq!(app.active_mode, mode_before);
    }

    #[test]
    fn slash_plan_send_error_keeps_the_line_in_the_composer() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        // No `srxd` listens in this empty state directory, so the send fails.
        let dir =
            std::env::temp_dir().join(format!("srx-tui-slash-send-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create state dir: {e}"));
        let bridge = DaemonBridge::new(dir.clone());
        let _ = dispatch_submitted_line(&mut app, "/plan hello", &ctx, None, Some(&bridge));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(app.composer.buffer, "/plan hello");
        assert!(app.chat_lines.iter().any(|l| l == "> /plan hello"));
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.starts_with("[chat error]") && l.contains("kept in the composer"))
        );
        assert_eq!(app.active_mode, "Plan");
    }

    #[test]
    fn steer_over_the_send_budget_is_kept_not_sent() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        // Quotes double under JSON escaping, so 48 KiB of quotes exceeds the 64 KiB frame.
        let quotes = "\"".repeat(MAX_COMPOSER_BUF_BYTES);
        app.composer.buffer = quotes.clone();
        let steer = KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT);
        let _ = handle_key_event(&mut app, steer, &ctx, None, None);
        assert!(
            app.composer.buffer == quotes,
            "oversize steer must stay in the composer; composer holds {} of {} bytes",
            app.composer.buffer.len(),
            quotes.len()
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("over the 64 KiB send limit"))
        );
        assert!(!app.chat_lines.iter().any(|l| l.starts_with("[steer]")));
    }

    #[test]
    fn steer_send_error_keeps_the_line_in_the_composer() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        // No `srxd` listens in this empty state directory, so the send fails.
        let dir =
            std::env::temp_dir().join(format!("srx-tui-steer-send-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create state dir: {e}"));
        let bridge = DaemonBridge::new(dir.clone());
        app.composer.buffer = "steer hello".to_owned();
        let steer = KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT);
        let _ = handle_key_event(&mut app, steer, &ctx, None, Some(&bridge));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(app.composer.buffer, "steer hello");
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.starts_with("[chat error]") && l.contains("kept in the composer"))
        );
    }

    #[test]
    fn tui_thread_use_and_local_state_sync_helpers() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let make_thread = |id: &str, title: &str, provider: &str| srx_proto::ThreadRecord {
            id: id.to_owned(),
            title: title.to_owned(),
            provider: provider.to_owned(),
            model: "default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 1,
            queued_count: 0,
            created_ns: 0,
            updated_ns: 0,
        };
        app.threads = vec![
            make_thread("thr-alpha-111", "Alpha", "claude"),
            make_thread("thr-beta-222", "Beta", "codex"),
            make_thread("thr-alpha-999", "Alpha 2", "local"),
        ];

        // Ambiguous prefix fails closed without changing selection.
        let _ = dispatch_submitted_line(&mut app, "/thread use thr-alpha", &ctx, None, None);
        assert!(app.active_thread_id.is_none());
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("ambiguous"))
        );

        // Unique prefix selects exact thread.
        let _ = dispatch_submitted_line(&mut app, "/thread use thr-beta", &ctx, None, None);
        assert_eq!(app.active_thread_id.as_deref(), Some("thr-beta-222"));
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("[thread] active -> thr-beta-222"))
        );

        // Model swap updates cached provider/model immediately.
        let mut swapped = app.threads[1].clone();
        swapped.provider = "opencode".to_owned();
        swapped.model = "qwen".to_owned();
        sync_thread_model_local(&mut app, &swapped);
        assert_eq!(app.threads[1].provider, "opencode");
        assert_eq!(app.threads[1].model, "qwen");

        // Handoff inserts target thread and selects it.
        let target = make_thread("thr-handoff-333", "Beta -> local", "local");
        sync_thread_handoff_local(&mut app, &target);
        assert_eq!(app.active_thread_id.as_deref(), Some("thr-handoff-333"));
        assert!(app.threads.iter().any(|t| t.id == "thr-handoff-333"));

        // Checkpoint bumps turn_count on matching thread.
        let cp = srx_proto::ThreadCheckpointRecord {
            id: "cp-1".to_owned(),
            thread_id: "thr-handoff-333".to_owned(),
            turn_index: 4,
            label: "after tests".to_owned(),
            tree_oid: "0123456789abcdef".to_owned(),
            diff_summary: "clean".to_owned(),
            created_ns: 0,
            reverted: false,
        };
        sync_thread_checkpoint_local(&mut app, &cp);
        assert_eq!(
            app.threads
                .iter()
                .find(|t| t.id == "thr-handoff-333")
                .map(|t| t.turn_count),
            Some(4)
        );
    }

    #[test]
    fn inline_edit_slash_commands_fail_closed_offline_and_accept_staged() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let _ = dispatch_submitted_line(&mut app, "/edit add docs", &ctx, None, None);
        assert_eq!(
            app.editor.inline_edit.as_ref().map(|s| s.status),
            Some(srx_editor::InlineCommandStatus::Failed)
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Unavailable offline"))
        );

        let _ = dispatch_submitted_line(&mut app, "/edit-reject", &ctx, None, None);
        assert!(app.editor.inline_edit.is_none());

        assert!(app.editor.open_inline_edit("doc").is_ok());
        assert!(
            app.editor
                .stage_inline_edit_reanchored("/// Doc.\n".to_owned())
                .is_ok()
        );
        let _ = dispatch_submitted_line(&mut app, "/edit-accept", &ctx, None, None);
        assert!(app.editor.text().contains("/// Doc."));
    }

    #[test]
    fn attach_inserts_reference_into_message_and_blocks_protected_files() {
        let root = std::env::temp_dir().join(format!(
            "srx-tui-attach-ref-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(root.join("src/foo.rs"), "pub fn foo() {}\n")
            .unwrap_or_else(|e| panic!("write foo: {e}"));
        std::fs::write(root.join(".env"), "SECRET=1\n")
            .unwrap_or_else(|e| panic!("write env: {e}"));

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();

        // A real workspace file is added to the message as an `@` reference,
        // the way the model actually reads it. It is never queued invisibly.
        let _ = dispatch_submitted_line(&mut app, "/attach src/foo.rs", &ctx, Some(&root), None);
        assert_eq!(app.composer.buffer, "@src/foo.rs ");
        assert!(
            app.attachments.is_empty(),
            "no hidden queue may hold a file that srxd never sends"
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Added src/foo.rs")),
            "the terminal must confirm the reference, not a false attachment"
        );
        assert!(
            !app.chat_lines
                .iter()
                .any(|l| l.contains("Attached src/foo.rs")),
            "the terminal must not claim a file is attached"
        );

        // A protected file is refused and no reference is inserted.
        app.composer.buffer.clear();
        let _ = dispatch_submitted_line(&mut app, "/attach .env", &ctx, Some(&root), None);
        assert_eq!(app.composer.buffer, "/attach .env");
        assert!(app.attachments.is_empty());
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Protected file blocked")),
            "the terminal must block protected files"
        );

        // A missing file keeps the user's text so they can fix the path.
        app.composer.buffer.clear();
        let _ = dispatch_submitted_line(&mut app, "/attach nope.md", &ctx, Some(&root), None);
        assert_eq!(app.composer.buffer, "/attach nope.md");
        assert!(app.attachments.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quota_eta_and_pool_exhaustion_formatting() {
        assert_eq!(format_quota_eta(100, 100), None);
        assert_eq!(
            format_quota_eta(46_000_000_000, 1_000_000_000).as_deref(),
            Some("45s")
        );
        assert_eq!(
            format_quota_eta(253_000_000_000, 1_000_000_000).as_deref(),
            Some("4m 12s")
        );
        assert_eq!(
            format_quota_eta(8_101_000_000_000, 1_000_000_000).as_deref(),
            Some("2h 15m")
        );
        assert_eq!(
            format_quota_eta(273_601_000_000_000, 1_000_000_000).as_deref(),
            Some("3d 4h")
        );

        let def_req =
            parse_tui_pool_action_args(&["switch", "openai", "fp1", "default"], Some("sess-a"))
                .unwrap_or_else(|e| panic!("default switch: {e}"));
        assert_eq!(def_req.scope.as_deref(), Some("default"));
        assert_eq!(def_req.session_id, None);

        let pin_req =
            parse_tui_pool_action_args(&["switch", "openai", "fp1", "pin_thread"], Some("sess-a"))
                .unwrap_or_else(|e| panic!("pin switch: {e}"));
        assert_eq!(pin_req.scope.as_deref(), Some("pin_thread"));
        assert_eq!(pin_req.session_id.as_deref(), Some("sess-a"));

        let next_req = parse_tui_pool_action_args(
            &["switch", "openai", "fp1", "next_turn", "sess-explicit"],
            Some("sess-a"),
        )
        .unwrap_or_else(|e| panic!("next_turn switch: {e}"));
        assert_eq!(next_req.scope.as_deref(), Some("next_turn"));
        assert_eq!(next_req.session_id.as_deref(), Some("sess-explicit"));

        assert!(
            parse_tui_pool_action_args(&["switch", "openai", "fp1", "pin_thread"], None).is_err()
        );
        assert!(
            parse_tui_pool_action_args(&["switch", "openai", "fp1", "bogus"], Some("sess-a"))
                .is_err()
        );

        let unpin_active = parse_tui_pool_action_args(&["unpin", "openai", "fp1"], Some("sess-a"))
            .unwrap_or_else(|e| panic!("unpin active: {e}"));
        assert_eq!(unpin_active.action, "unpin");
        assert_eq!(unpin_active.scope, None);
        assert_eq!(unpin_active.session_id.as_deref(), Some("sess-a"));

        let unpin_explicit = parse_tui_pool_action_args(
            &["unpin", "openai", "fp1", "sess-explicit"],
            Some("sess-a"),
        )
        .unwrap_or_else(|e| panic!("unpin explicit: {e}"));
        assert_eq!(unpin_explicit.action, "unpin");
        assert_eq!(unpin_explicit.scope, None);
        assert_eq!(unpin_explicit.session_id.as_deref(), Some("sess-explicit"));

        assert!(parse_tui_pool_action_args(&["unpin", "openai", "fp1"], None).is_err());

        let now_ns = 1_000_000_000i64;
        let healthy = srx_proto::PoolStatusResp {
            quota_revision: 1,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: false,
                reason_code: None,
                consecutive_faults: 0,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        };
        assert_eq!(format_pool_exhaustion_line(&healthy, None, now_ns), None);

        let exhausted = srx_proto::PoolStatusResp {
            quota_revision: 2,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp1111111111".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: Some("429_rate_limit".to_owned()),
                    consecutive_faults: 2,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 840_000_000_000),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp2222222222".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "team".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "reauth_required".to_owned(),
                    draining: false,
                    reason_code: Some("401_expired".to_owned()),
                    consecutive_faults: 3,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: now_ns,
                },
            ],
            session_overrides: Vec::new(),
        };
        let line = format_pool_exhaustion_line(&exhausted, None, now_ns)
            .unwrap_or_else(|| panic!("expected exhaustion line"));
        assert!(line.contains("All 2 accounts unavailable"));
        assert!(line.contains("1 cooldown"));
        assert!(line.contains("1 re-auth"));
        assert!(line.contains("14m 0s"));

        let sec = 1_000_000_000i64;
        // Single exhausted window alongside healthy window marks pool exhausted with 3h ETA (not 2m).
        let one_acct_pool = srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp_a".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "a".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: false,
                reason_code: None,
                consecutive_faults: 0,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        };
        let mixed_windows = srx_proto::QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp_a".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp_a".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "a".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: false,
                    limit_requests: Some(100),
                    remaining_requests: Some(0),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(0),
                    reset_at_ns: Some(now_ns + 3 * 3600 * sec),
                    staleness_ms: 0,
                    updated_ns: now_ns,
                },
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp_a".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "a".to_owned(),
                    window_kind: "rolling_7d".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: false,
                    limit_requests: Some(1_000),
                    remaining_requests: Some(500),
                    limit_tokens: Some(1_000_000),
                    remaining_tokens: Some(500_000),
                    reset_at_ns: Some(now_ns + 120 * sec),
                    staleness_ms: 0,
                    updated_ns: now_ns,
                },
            ],
        };
        let mixed_line = format_pool_exhaustion_line(&one_acct_pool, Some(&mixed_windows), now_ns)
            .unwrap_or_else(|| panic!("expected exhaustion for single empty window"));
        assert!(
            mixed_line.contains("earliest reset in 3h 0m"),
            "got: {mixed_line}"
        );

        // Expired zero-remaining window does not mark an active account exhausted.
        let expired_windows = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                reset_at_ns: Some(now_ns),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows.clone()
        };
        assert_eq!(
            format_pool_exhaustion_line(&one_acct_pool, Some(&expired_windows), now_ns),
            None
        );

        // Manual-only (reauth_required/quarantined) accounts must not inject misleading ETA.
        let manual_pool = srx_proto::PoolStatusResp {
            quota_revision: 4,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp_m".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "m".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "reauth_required".to_owned(),
                draining: false,
                reason_code: Some("401".to_owned()),
                consecutive_faults: 3,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        };
        let manual_windows = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp_m".to_owned(),
                reset_at_ns: Some(now_ns + 60 * sec),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows.clone()
        };
        let manual_line = format_pool_exhaustion_line(&manual_pool, Some(&manual_windows), now_ns)
            .unwrap_or_else(|| panic!("expected manual exhaustion line"));
        assert!(
            !manual_line.contains("earliest reset"),
            "got: {manual_line}"
        );

        // Per-account max (cooldown +10m vs window +2h => 2h) folded with pool-wide min (15m => 15m).
        let two_acct = srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp_1".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "one".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 1,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 600 * sec),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp_2".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "two".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: None,
                    consecutive_faults: 1,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 900 * sec),
                    updated_ns: now_ns,
                },
            ],
            session_overrides: Vec::new(),
        };
        let one_win = srx_proto::QuotaSummaryResp {
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp_1".to_owned(),
                reset_at_ns: Some(now_ns + 2 * 3600 * sec),
                ..mixed_windows.windows[0].clone()
            }],
            ..mixed_windows
        };
        let multi_line_single = format_pool_exhaustion_line(
            &srx_proto::PoolStatusResp {
                quota_revision: 5,
                accounts: vec![two_acct.accounts[0].clone()],
                session_overrides: Vec::new(),
            },
            Some(&one_win),
            now_ns,
        )
        .unwrap_or_else(|| panic!("expected single-acct multi-timer line"));
        assert!(
            multi_line_single.contains("earliest reset in 2h 0m"),
            "got: {multi_line_single}"
        );

        let multi_line_pool = format_pool_exhaustion_line(&two_acct, Some(&one_win), now_ns)
            .unwrap_or_else(|| panic!("expected two-acct line"));
        assert!(
            multi_line_pool.contains("earliest reset in 15m 0s"),
            "got: {multi_line_pool}"
        );
    }

    #[test]
    fn identity_slash_commands_validate_inputs_and_enforce_airgap() {
        let mut app = TuiApp::new();
        // Bare /id keeps opening the read-only overlay.
        assert_eq!(
            app.handle_slash_command("/id", srx_kernel::PathRedactionContext::default()),
            SlashCommandResult::OpenedIdentity
        );
        // Subcommand routes through IdentityCmd.
        let hex = "ab".repeat(32);
        assert_eq!(
            app.handle_slash_command(
                &format!("/id revoke {hex}"),
                srx_kernel::PathRedactionContext::default(),
            ),
            SlashCommandResult::IdentityCmd(format!("revoke {hex}"))
        );

        handle_identity_slash_cmd(&mut app, "revoke short", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("64 ASCII hex"))
        );

        handle_identity_slash_cmd(&mut app, "revoke srx-rk1-secret", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("recovery-kit"))
        );

        let zero_hex = "00".repeat(32);
        for cmd in [
            format!("revoke {zero_hex}"),
            format!("add {zero_hex} desk desktop"),
            format!("fed revoke {zero_hex}"),
        ] {
            handle_identity_slash_cmd(&mut app, &cmd, None);
            assert!(
                app.chat_lines
                    .last()
                    .is_some_and(|l| l.contains("all-zero")),
                "expected all-zero rejection for `{cmd}`"
            );
        }
        for bad_label in ["Bad\u{E0001}Label", "Bad\u{00AD}Label"] {
            handle_identity_slash_cmd(&mut app, &format!("add {hex} {bad_label}"), None);
            assert!(
                app.chat_lines
                    .last()
                    .is_some_and(|l| l.contains("disallowed control or bidi")),
                "expected unicode rejection for `{bad_label:?}`"
            );
        }
        handle_identity_slash_cmd(&mut app, "link-tv PAIR\u{E0001}1234 tv-label", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("invalid TV pairing code"))
        );

        app.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        handle_identity_slash_cmd(&mut app, "fed bind https://idp.example.com", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("AirgapLocal"))
        );

        app.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        handle_identity_slash_cmd(&mut app, "fed bind https://idp.example.com", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("srx id fed bind"))
        );

        for cmd in [
            format!("add {hex} tablet-1 tablet"),
            format!("revoke {hex}"),
            "link-tv PAIR-1234 living-room-tv".to_owned(),
            format!("fed revoke {hex}"),
        ] {
            handle_identity_slash_cmd(&mut app, &cmd, None);
            assert!(
                app.chat_lines
                    .last()
                    .is_some_and(|l| l.contains("Daemon not connected")),
                "expected valid command `{cmd}` to reach daemon guard"
            );
        }
    }

    #[test]
    fn short_tui_identity_id_is_utf8_safe_and_redacts_secrets() {
        // Multi-byte UTF-8 crossing byte offset 12 truncates on char boundary without panic.
        assert_eq!(short_tui_identity_id("αβγδεζηθικλμνξ"), "αβγδεζηθικλμ");
        // ANSI escapes and BiDi controls are stripped before taking 12 chars.
        assert_eq!(
            short_tui_identity_id("\x1b[31mabcd\u{202E}ef0123456789\x1b[0m"),
            "abcdef012345"
        );
        // Recovery kit and PQC key markers stay redacted intact rather than leaking or truncating.
        for secret in [
            "SRX-RK1-MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPI",
            "srx-pqc-sk1:deadbeef",
            "SRX-PQC-WRAP1:cafebabe",
        ] {
            let out = short_tui_identity_id(secret);
            assert!(
                out.contains("[REDACTED"),
                "expected redaction sentinel for {secret}, got {out:?}"
            );
            assert!(!out.to_ascii_lowercase().contains("srx-rk1-"));
            assert!(!out.to_ascii_lowercase().contains("srx-pqc-sk1:"));
            assert!(!out.to_ascii_lowercase().contains("srx-pqc-wrap1:"));
        }
    }

    #[test]
    fn ptc_slash_cmd_offline_guards_preserve_state() {
        let mut app = TuiApp::new();
        handle_ptc_slash_cmd(&mut app, "help", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("Usage: /ptc"))
        );

        handle_ptc_slash_cmd(&mut app, "status", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("No active Code Mode trace"))
        );

        handle_ptc_slash_cmd(&mut app, "approve not-hex", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("32 hex characters"))
        );

        handle_ptc_slash_cmd(&mut app, "approve 00000000000000000000000000000000", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("non-zero"))
        );

        let sid = srx_proto::SessionId([0xab; 16]);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "deploy".to_owned(),
                server_id: None,
                resource_path: "prod".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "confirm".to_owned(),
                expires_ns: 99,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 9,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 10,
                host_calls_used: 1,
                peak_heap_bytes: 512,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::VerifiedArtifact,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 9,
                    session_id: sid,
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }),
            },
        };
        app.apply_ptc_run_rep(&rep);

        handle_ptc_slash_cmd(&mut app, "status", None);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("Offline trace:") && l.contains("rollback_paths=1"))
        );

        handle_ptc_slash_cmd(&mut app, "approve", None);
        assert!(app.has_pending_approval());
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("stays pending"))
        );

        handle_ptc_slash_cmd(&mut app, "undo", None);
        assert!(app.diff_review.active_toast.is_some());
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("rollback handle kept"))
        );
    }

    #[test]
    fn tui_runtime_sublime_wave5h_live_key_dispatch_multicursor_and_snippet_tab() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        app.editor =
            crate::editor::TuiEditorState::open_text("lib.rs", "alpha beta alpha\ngamma\n");
        assert!(
            app.editor
                .import_sublime_keymap(r#"[{"keys":["alt+b"],"command":"toggle_bookmark"}]"#)
                .is_ok()
        );
        assert!(
            app.editor
                .import_sublime_snippet(
                    r#"<snippet><content><![CDATA[fn ${1:hi}() {}]]></content><tabTrigger>fnh</tabTrigger></snippet>"#,
                )
                .is_ok()
        );

        // Imported alt+b dispatches live bookmark toggle in TuiPane::Editor.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('b'), KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.bookmarked_lines(), vec![0]);

        // Ctrl+D twice from bare caret selects both `alpha` words; typing replaces both.
        app.editor.session.cursors = srx_editor::MultiCursorState::new(
            srx_editor::CursorSelection::caret(srx_editor::CharOffset(2)),
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('Z'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "Z beta Z\ngamma\n");

        // Escape collapses to 1 cursor.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.session.cursors.selections.len(), 1);

        // Ctrl+A, Ctrl+Shift+L splits lines, Delete clears all, Ctrl+Z restores.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(
                KeyCode::Char('L'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT,
            ),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.session.cursors.selections.len(), 3);
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "\n\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "Z beta Z\ngamma\n");

        // Typing snippet trigger + Tab expands in place.
        app.editor.select_all();
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        for ch in ['f', 'n', 'h'] {
            let _ = handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
                &ctx,
                None,
                None,
            );
        }
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "fn hi() {}");
    }

    #[test]
    fn tui_runtime_settings_set_validates_work_mode_and_browser_tab_muted() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();

        let _ = dispatch_submitted_line(
            &mut app,
            "/settings set work_mode invalid",
            &ctx,
            None,
            None,
        );
        assert!(app.chat_lines.iter().any(|l| {
            l.contains("[settings] work_mode must be software_engineering or knowledge_work.")
        }));

        let _ = dispatch_submitted_line(
            &mut app,
            "/settings set browser_tab_muted maybe",
            &ctx,
            None,
            None,
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[settings] browser_tab_muted must be true or false."))
        );

        app.chat_lines.clear();
        let _ = dispatch_submitted_line(
            &mut app,
            "/settings set work_mode knowledge-work",
            &ctx,
            None,
            None,
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/settings set browser_tab_muted true",
            &ctx,
            None,
            None,
        );
        assert!(
            !app.chat_lines
                .iter()
                .any(|l| l.contains("unknown key") || l.contains("must be"))
        );
    }

    #[test]
    fn tui_runtime_sublime_wave5i_line_ops_and_comment_keys() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        app.editor = crate::editor::TuiEditorState::open_text("lib.rs", "alpha\nbeta\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('/'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "// alpha\nbeta\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('/'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nbeta\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(
                KeyCode::Char('D'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT,
            ),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nalpha\nbeta\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Down, KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nbeta\nalpha\n");
        // Cursor follows swapped `alpha` onto line 2.
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char(']'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nbeta\n    alpha\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('['), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nbeta\nalpha\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(
                KeyCode::Char('K'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT,
            ),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nbeta\n");
        let _ = app.editor.goto_compound(":1:1");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha beta\n");
    }

    #[test]
    fn tui_runtime_sublime_wave5j_chords_and_navigation_keys() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        app.editor = crate::editor::TuiEditorState::open_text("lib.rs", "zeta\nalpha\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::F(9), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nzeta\n");

        let _ = app.editor.goto_compound(":1:2");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "ALPHA\nzeta\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "alpha\nzeta\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "lapha\nzeta\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(0), srx_editor::CharOffset(6))
        );

        let _ = app.editor.goto_compound(":1:1");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Down, KeyModifiers::ALT | KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.session.cursors.selections.len(), 2);
    }

    #[test]
    fn tui_runtime_sublime_wave5k_clipboard_and_history_keys() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.active_pane = crate::app::TuiPane::Editor;
        app.editor = crate::editor::TuiEditorState::open_text("lib.rs", "one\ntwo\n");

        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "two\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "one\ntwo\n");
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        let _ = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text(), "one\none\ntwo\n");
    }

    #[test]
    fn tui_identity_validators_and_sanitizer_reject_obfuscated_secrets_and_ansi() {
        assert!(validate_tui_hex_64("S\u{200B}RX-RK1-SECRET").is_err());
        assert!(validate_tui_hex_64("srx-pqc-sk1:deadbeef").is_err());
        assert!(validate_tui_identity_label("S\u{200B}RX-RK1-SECRET").is_err());
        assert!(validate_tui_identity_label("srx-pqc-wrap1:cafebabe").is_err());

        let sanitized_rk = sanitize_tui_identity_line("\x1b[31mS\u{200B}RX-RK1-TOPSECRET\x1b[0m");
        assert!(!sanitized_rk.contains('\x1b'));
        assert!(!sanitized_rk.to_ascii_lowercase().contains("srx-rk1-"));
        assert!(sanitized_rk.contains("[REDACTED:SRX]"));

        let sanitized_pqc = sanitize_tui_identity_line("err: \u{202E}srx-pqc-sk1:deadbeef");
        assert!(!sanitized_pqc.contains('\u{202E}'));
        assert!(!sanitized_pqc.to_ascii_lowercase().contains("srx-pqc-sk1:"));
        assert!(sanitized_pqc.contains("[REDACTED:SRX]"));
    }

    #[test]
    fn tui_roam_thing_id_isolates_by_place_and_kind() {
        assert_ne!(
            tui_roam_thing_id("global", srx_proto::RoamThingKind::Instructions, "Rules"),
            tui_roam_thing_id("p1", srx_proto::RoamThingKind::Instructions, "Rules")
        );
        assert_ne!(
            tui_roam_thing_id("global", srx_proto::RoamThingKind::Document, "Rules"),
            tui_roam_thing_id("global", srx_proto::RoamThingKind::Instructions, "Rules")
        );
        assert_eq!(
            tui_roam_thing_id("P1", srx_proto::RoamThingKind::Instructions, "Team Rules!"),
            format!(
                "thing-p1-{}-team-rules",
                srx_proto::RoamThingKind::Instructions as u8
            )
        );
    }

    #[test]
    fn tui_roam_invite_line_badges_active_exhausted_expired_and_revoked() {
        let base = srx_proto::RoamInviteDto {
            invite_id: "inv-1".to_owned(),
            slug: "slug-a".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: srx_proto::RoamRole::Participant,
            max_uses: 2,
            used_count: 1,
            expires_ns: 200,
            revoked_ns: None,
        };
        assert_eq!(
            format_tui_roam_invite_line(&base, 100),
            "  inv-1 /r/slug-a Participant (1/2)"
        );
        let exhausted = srx_proto::RoamInviteDto {
            used_count: 2,
            ..base.clone()
        };
        assert!(format_tui_roam_invite_line(&exhausted, 100).ends_with("[exhausted]"));
        let expired = srx_proto::RoamInviteDto {
            expires_ns: 100,
            ..base.clone()
        };
        assert!(format_tui_roam_invite_line(&expired, 100).ends_with("[expired]"));
        let revoked = srx_proto::RoamInviteDto {
            revoked_ns: Some(50),
            ..base
        };
        assert!(format_tui_roam_invite_line(&revoked, 100).ends_with("[revoked]"));
    }

    #[test]
    fn roam_slash_arg_parsers_handle_docs_places_canvas_and_search() {
        assert_eq!(parse_roam_docs_args(""), (None, false, None));
        assert_eq!(
            parse_roam_docs_args("roam.plugins outline"),
            (Some("roam.plugins".to_owned()), true, None)
        );
        assert_eq!(
            parse_roam_docs_args("roam.plugins Discovery & Precedence"),
            (
                Some("roam.plugins".to_owned()),
                false,
                Some("Discovery & Precedence".to_owned())
            )
        );

        assert_eq!(parse_roam_place_create_args(""), None);
        assert_eq!(
            parse_roam_place_create_args("Demo isolated"),
            Some(("Demo".to_owned(), "global".to_owned(), true))
        );
        assert_eq!(
            parse_roam_place_create_args("Demo p1 isolated"),
            Some(("Demo".to_owned(), "p1".to_owned(), true))
        );
        assert_eq!(
            parse_roam_place_create_args("Demo p1"),
            Some(("Demo".to_owned(), "p1".to_owned(), false))
        );

        assert_eq!(parse_roam_place_move_args("p1"), None);
        assert_eq!(
            parse_roam_place_move_args("p1 p2 dry-run"),
            Some(("p1".to_owned(), "p2".to_owned(), true))
        );
        assert_eq!(
            parse_roam_place_move_args("p1 p2 --dry-run"),
            Some(("p1".to_owned(), "p2".to_owned(), true))
        );
        assert_eq!(
            parse_roam_place_move_args("p1 p2"),
            Some(("p1".to_owned(), "p2".to_owned(), false))
        );

        assert_eq!(
            parse_roam_place_prefix("place:p1 add box Hi"),
            (Some("p1".to_owned()), "add box Hi".to_owned())
        );
        assert_eq!(
            parse_roam_place_prefix("place:p1 release notes"),
            (Some("p1".to_owned()), "release notes".to_owned())
        );
        assert_eq!(
            parse_roam_place_prefix("place: release notes"),
            (None, "release notes".to_owned())
        );
        assert_eq!(
            parse_roam_place_prefix("release notes"),
            (None, "release notes".to_owned())
        );

        assert_eq!(
            parse_roam_inbox_respond_args("req-1"),
            Ok(("req-1".to_owned(), None, None))
        );
        assert_eq!(
            parse_roam_inbox_respond_args("req-1 admin rcpt-1"),
            Ok((
                "req-1".to_owned(),
                Some(srx_proto::RoamRole::Admin),
                Some("rcpt-1".to_owned())
            ))
        );
        assert!(parse_roam_inbox_respond_args("req-1 bogus").is_err());
        assert!(parse_roam_inbox_respond_args("").is_err());

        assert_eq!(
            parse_roam_place_prefix("place:place:p1 notes"),
            (Some("place:p1".to_owned()), "notes".to_owned())
        );
        assert_eq!(
            parse_roam_invite_create_args(None, None),
            Ok((srx_proto::RoamRole::Participant, "global".to_owned()))
        );
        assert_eq!(
            parse_roam_invite_create_args(Some("viewer"), Some("p1")),
            Ok((srx_proto::RoamRole::Viewer, "p1".to_owned()))
        );
        assert_eq!(
            parse_roam_invite_create_args(Some("editor"), None),
            Ok((srx_proto::RoamRole::Editor, "global".to_owned()))
        );
        assert!(parse_roam_invite_create_args(Some("admin"), None).is_err());
        assert!(parse_roam_invite_create_args(Some("bogus"), None).is_err());

        assert_eq!(
            parse_roam_thing_create_args("document", "inherit"),
            Ok((
                srx_proto::RoamThingKind::Document,
                srx_proto::RoamInheritMode::Inherit
            ))
        );
        assert_eq!(
            parse_roam_thing_create_args("instructions", "override"),
            Ok((
                srx_proto::RoamThingKind::Instructions,
                srx_proto::RoamInheritMode::OverrideHere
            ))
        );
        assert_eq!(
            parse_roam_thing_create_args("mcp-server", "disable"),
            Ok((
                srx_proto::RoamThingKind::McpServer,
                srx_proto::RoamInheritMode::DisableHere
            ))
        );
        assert!(parse_roam_thing_create_args("bogus", "inherit").is_err());
        assert!(parse_roam_thing_create_args("document", "bogus").is_err());
    }

    #[test]
    fn spaces_and_viewport_handlers_fail_closed_offline_and_on_bad_inputs() {
        let mut app = TuiApp::new();
        handle_spaces_slash_cmd(&mut app, "list", None);
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Daemon not connected"))
        );

        app.chat_lines.clear();
        handle_spaces_slash_cmd(&mut app, "help", None);
        assert!(app.chat_lines.iter().any(|l| l.contains("confirm-edit")));

        app.chat_lines.clear();
        handle_viewport_slash_cmd(&mut app, "open vp-1 https://example.com", None);
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("Daemon not connected"))
        );

        app.chat_lines.clear();
        handle_viewport_slash_cmd(&mut app, "status", None);
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("no active viewport session"))
        );

        assert!(validate_tui_slug("team-1_ok", "space_id").is_ok());
        assert!(validate_tui_slug("BAD/ID", "space_id").is_err());
        assert!(validate_tui_slug("", "space_id").is_err());
        assert!(validate_tui_hex_exact(&"ab".repeat(16), 32, "req").is_ok());
        assert!(validate_tui_hex_exact("zz", 32, "req").is_err());
        assert_eq!(
            split_optional_pipe_json(r#"{"a":1} | {"b":2}"#),
            (r#"{"a":1}"#, Some(r#"{"b":2}"#))
        );
        assert_eq!(split_optional_pipe_json(r#"{"a":1}"#), (r#"{"a":1}"#, None));
        assert!(validate_tui_json_doc("not-json", "node").is_err());
        assert!(validate_tui_json_doc(r#"{"k":1}"#, "node").is_ok());
    }

    #[test]
    fn new_page_and_missing_journal_use_empty_cas_baseline() {
        let root = std::env::temp_dir().join(format!("srx-tui-newpage-cas-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir vault: {e}"));
        let empty_hash = srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(""));
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();

        // `/new-page` with no file on disk drafts the page in memory.
        let page_rel = app
            .outliner
            .create_page_rel_path("Foo")
            .unwrap_or_else(|e| panic!("page rel path: {e}"));
        assert!(!root.join(&page_rel).exists());
        let _ = dispatch_submitted_line(&mut app, "/new-page Foo", &ctx, Some(&root), None);
        assert_eq!(app.outliner.active_rel_path, page_rel);
        assert_eq!(app.outliner.source_text, "title:: Foo\n- \n");
        assert!(app.outliner.dirty);
        assert!(app.outliner.active);
        assert!(app.outliner.editing_mode);
        assert!(app.outliner.undo_stack.is_empty());
        assert_eq!(
            app.outliner.persisted_text_len, 0,
            "new page CAS baseline must be the absent file"
        );
        assert_eq!(app.outliner.persisted_blake3, empty_hash);

        // `/journal <date>` on a missing journal inside the vault drafts the starter.
        let _ = dispatch_submitted_line(&mut app, "/journal 2030-01-01", &ctx, Some(&root), None);
        assert_eq!(app.outliner.active_rel_path, "journals/2030_01_01.md");
        assert_eq!(app.outliner.source_text, "- Today\n");
        assert!(app.outliner.dirty);
        assert!(!app.outliner.editing_mode);
        assert!(app.outliner.undo_stack.is_empty());
        assert_eq!(
            app.outliner.persisted_text_len, 0,
            "missing journal CAS baseline must be the absent file"
        );
        assert_eq!(app.outliner.persisted_blake3, empty_hash);

        // `/journal <date>` without a workspace root drafts the same baseline.
        let _ = dispatch_submitted_line(&mut app, "/journal 2031-02-03", &ctx, None, None);
        assert_eq!(app.outliner.active_rel_path, "journals/2031_02_03.md");
        assert_eq!(app.outliner.source_text, "- Today\n");
        assert!(app.outliner.dirty);
        assert_eq!(app.outliner.persisted_text_len, 0);
        assert_eq!(app.outliner.persisted_blake3, empty_hash);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wave25_tui_move_rename_and_voice_validators_fail_closed() {
        assert!(validate_tui_session_move_target("repo-mobile").is_ok());
        for bad_repo in [
            "",
            "   ",
            "../escape",
            "-flag",
            "a/b",
            "a b",
            "repo\u{202E}x",
        ] {
            assert!(validate_tui_session_move_target(bad_repo).is_err());
        }
        assert!(validate_tui_session_title("Clean Title").is_ok());
        for bad_title in ["", "   ", "Bad\u{202E}Title", "Line1\nLine2"] {
            assert!(validate_tui_session_title(bad_title).is_err());
        }
        assert!(validate_tui_voice_transcript("status check").is_ok());
        assert!(validate_tui_voice_transcript("   ").is_err());
        assert!(validate_tui_voice_transcript(&"a".repeat(4_097)).is_err());
    }

    #[test]
    fn wave28_tui_pair_surface_id_and_pins_validators_fail_closed() {
        assert_eq!(
            validate_tui_pair_surface(" ios ").ok().as_deref(),
            Some("ios")
        );
        assert_eq!(
            validate_tui_pair_surface("tv-kiosk").ok().as_deref(),
            Some("tv-kiosk")
        );
        let too_long = "a".repeat(33);
        for bad in ["", "   ", "ios&admin=1", "ios\u{202E}1", &too_long] {
            assert!(validate_tui_pair_surface(bad).is_err());
        }
        assert_eq!(validate_tui_opencode_id(" s1 ").ok().as_deref(), Some("s1"));
        for bad in ["", "   ", "bad id", "s\u{202E}1"] {
            assert!(validate_tui_opencode_id(bad).is_err());
        }
        assert!(validate_tui_pin_ids(&["s1", "s2"]).is_ok());
        assert!(validate_tui_pin_ids(&["s1", "bad id"]).is_err());
        let too_many: Vec<&str> = vec!["s1"; 129];
        assert!(validate_tui_pin_ids(&too_many).is_err());
    }

    #[test]
    fn wave29_tui_session_import_validator_fail_closed() {
        let ok = srx_proto::ChatSessionExportResp {
            schema_version: 1,
            sanitized: true,
            session: srx_proto::ChatSessionRecord {
                session_id: "s1".to_owned(),
                parent_session_id: None,
                repo_id: "repo-core".to_owned(),
                title: "Wave 29".to_owned(),
                agent_mode: "Build".to_owned(),
                autonomy_mode: "Manual".to_owned(),
                sandbox_tier: "Standard".to_owned(),
                egress_tier: "AirgapLocal".to_owned(),
                tainted: false,
                archived: false,
                created_ns: 0,
                updated_ns: 0,
                worktree_id: None,
                terminal_session_id: None,
                browser_profile_id: None,
            },
            nodes: vec![srx_proto::ChatNodeRecord {
                node_id: "n1".to_owned(),
                session_id: "s1".to_owned(),
                turn_index: 0,
                role: "user".to_owned(),
                content: "hello".to_owned(),
                model_id: None,
                reasoning: None,
                trust_rank: 0,
                tainted: false,
                payload_cas_hex: "0".repeat(64),
                created_ns: 0,
            }],
            sha256_hex: "a".repeat(64),
        };
        assert!(validate_tui_session_import(&ok).is_ok());
        let mut bad_ver = ok.clone();
        bad_ver.schema_version = 2;
        assert!(validate_tui_session_import(&bad_ver).is_err());
        let mut bad_repo = ok.clone();
        bad_repo.session.repo_id = "../escape".to_owned();
        assert!(validate_tui_session_import(&bad_repo).is_err());
        let mut bad_mode = ok.clone();
        bad_mode.session.agent_mode = "Root".to_owned();
        assert!(validate_tui_session_import(&bad_mode).is_err());
        let mut bad_hash = ok.clone();
        bad_hash.sha256_hex = "short".to_owned();
        assert!(validate_tui_session_import(&bad_hash).is_err());
        let mut bad_role = ok;
        bad_role.nodes[0].role = "kernel".to_owned();
        assert!(validate_tui_session_import(&bad_role).is_err());
    }

    #[test]
    fn wave30_tui_auth_diff_body_and_search_validators_fail_closed() {
        assert_eq!(validate_tui_auth_ident("openai"), Ok("openai".to_owned()));
        for bad in ["", "bad/id", "bad id", "a\u{202E}b"] {
            assert!(validate_tui_auth_ident(bad).is_err());
        }

        assert_eq!(
            validate_tui_keyring_ref("keychain://sharbh.openai/work"),
            Ok("keychain://sharbh.openai/work".to_owned())
        );
        for bad in [
            "sk-live-secret",
            "keychain://onlyservice",
            "keychain://svc/a/b",
            "keychain://svc/../x",
            "keychain://svc/acct\u{202E}",
        ] {
            assert!(validate_tui_keyring_ref(bad).is_err());
        }

        assert_eq!(
            validate_tui_diff_comment_body("check line\nplease"),
            Ok("check line\nplease".to_owned())
        );
        assert!(validate_tui_diff_comment_body("   ").is_err());
        assert!(validate_tui_diff_comment_body("bad\u{202E}body").is_err());
        assert!(validate_tui_diff_comment_body(&"x".repeat(4_097)).is_err());

        assert_eq!(
            validate_tui_search_needle(" Build "),
            Ok("build".to_owned())
        );
        assert!(validate_tui_search_needle("   ").is_err());
        assert!(validate_tui_search_needle("q\u{202E}").is_err());
        assert!(validate_tui_search_needle(&"a".repeat(257)).is_err());
    }

    #[test]
    fn wave31_tui_move_sessions_and_machine_remove_validators_fail_closed() {
        assert_eq!(
            validate_tui_machine_label(" build-box "),
            Ok("build-box".to_owned())
        );
        for bad in ["", "   ", "-flag", "bad label", "box\u{202E}1"] {
            assert!(validate_tui_machine_label(bad).is_err());
        }
        assert!(validate_tui_opencode_id("sess-1").is_ok());
        assert!(validate_tui_opencode_id("sess\u{202E}1").is_err());
        assert_eq!(validate_tui_search_needle(" Plan "), Ok("plan".to_owned()));
        assert!(validate_tui_search_needle("bad\u{202E}q").is_err());
    }

    #[test]
    fn ctrl_c_cancels_active_live_turn_and_quits_when_idle() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);

        let idle_action = handle_key_event(&mut app, ctrl_c, &ctx, None, None);
        assert_eq!(idle_action, TuiLoopAction::Quit);

        let (_tx, rx) = std::sync::mpsc::channel();
        app.live_chat = Some(crate::app::LiveChatWait {
            session_id: "sess-live".to_owned(),
            repo_id: None,
            baseline: None,
            turn_started: false,
            shown: 0,
            streamed_text: String::new(),
            events_baseline: None,
            events_started: false,
            events_shown: 0,
            assistant_line_open: false,
            prompt: String::new(),
            workspace_root: None,
            retried_restart: false,
            rx,
        });
        let active_action = handle_key_event(&mut app, ctrl_c, &ctx, None, None);
        assert_eq!(active_action, TuiLoopAction::Continue);
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[turn] Cancel requested.")),
            "expected cancel line in {:?}",
            app.chat_lines
        );
    }

    #[test]
    fn approval_decision_note_maps_scoped_session_only() {
        assert_eq!(
            approval_decision_note(ApprovalDecisionOption::AllowScopedSession),
            Some("allow_for_session".to_owned())
        );
        assert_eq!(
            approval_decision_note(ApprovalDecisionOption::AllowOnce),
            None
        );
        assert_eq!(approval_decision_note(ApprovalDecisionOption::Deny), None);
        assert_eq!(
            approval_decision_note(ApprovalDecisionOption::AskQuestion),
            None
        );
    }

    #[test]
    fn a_stored_chat_keeps_the_line_breaks_of_its_messages() {
        let mut app = TuiApp::new();
        let node = srx_proto::ChatNodeRecord {
            node_id: "n-1".to_owned(),
            session_id: "sess-r".to_owned(),
            turn_index: 1,
            role: "assistant".to_owned(),
            content: "intro\n- item\n    code".to_owned(),
            model_id: None,
            reasoning: None,
            trust_rank: 0,
            tainted: false,
            payload_cas_hex: String::new(),
            created_ns: 0,
        };
        replay_session_nodes_into_chat(&mut app, &[node]);
        assert_eq!(app.chat_lines, vec!["assistant> intro\n- item\n    code"]);
        // A notice stays one line.
        app.push_chat_line("a\nb");
        assert_eq!(app.chat_lines[1], "a b");
    }

    #[test]
    fn a_resumed_chat_is_never_less_strict_than_its_stored_or_selected_mode() {
        let mode = |selected: &str, stored: &str| mode_of_resumed_chat(selected, stored.to_owned());
        assert_eq!(mode("Build", "Plan"), "Plan");
        assert_eq!(mode("Build", "Explore"), "Explore");
        assert_eq!(mode("Plan", "Build"), "Plan");
        assert_eq!(mode("Build", "Build"), "Build");
    }

    #[test]
    fn replay_session_nodes_into_chat_clears_stale_lines_caps_and_scrubs_secrets() {
        let mut app = TuiApp::new();
        app.push_chat_line("stale line from previous session");
        let secret = format!("{}{}", "ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        let nodes: Vec<srx_proto::ChatNodeRecord> = (0..45)
            .map(|i| srx_proto::ChatNodeRecord {
                node_id: format!("n-{i}"),
                session_id: "sess-r".to_owned(),
                turn_index: i,
                role: if i % 2 == 0 {
                    "user".to_owned()
                } else {
                    "assistant".to_owned()
                },
                content: if i == 44 {
                    format!("msg-{i} {secret}")
                } else {
                    format!("msg-{i}")
                },
                model_id: None,
                reasoning: None,
                trust_rank: 0,
                tainted: false,
                payload_cas_hex: String::new(),
                created_ns: i as i64,
            })
            .collect();

        replay_session_nodes_into_chat(&mut app, &nodes);
        assert_eq!(app.chat_lines.len(), MAX_TUI_RESUME_REPLAY_NODES);
        assert!(
            !app.chat_lines.iter().any(|l| l.contains("stale line")),
            "stale line must be cleared"
        );
        assert!(
            !app.chat_lines.iter().any(|l| l.contains("msg-0")),
            "oldest nodes beyond cap must be dropped"
        );
        assert!(app.chat_lines[0].contains("msg-5"));
        assert!(app.chat_lines[0].starts_with("assistant> "));
        assert!(app.chat_lines[1].starts_with("you> "));
        let last = app.chat_lines.last().cloned().unwrap_or_default();
        assert!(last.contains("msg-44"));
        assert!(!last.contains("ghp_"), "secret leaked in replay: {last}");
    }

    #[test]
    fn terminal_restore_escapes_cover_paste_alt_screen_and_cursor() {
        let mut buf = Vec::new();
        write_terminal_restore_escapes(&mut buf);
        let seq = String::from_utf8_lossy(&buf);
        assert!(
            seq.contains("\u{1b}[?2004l"),
            "stops bracketed paste: {seq:?}"
        );
        assert!(
            seq.contains("\u{1b}[?1049l"),
            "leaves the alternate screen: {seq:?}"
        );
        assert!(seq.contains("\u{1b}[?25h"), "shows the cursor: {seq:?}");
    }
}

/// Extracts the highest `discovery_epoch` from drained `host_discovery.updated` push frames.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_host_discovery_updated_epoch(
    events: &[srx_proto::DaemonEventFrame],
) -> Option<u64> {
    events
        .iter()
        .filter(|ev| ev.topic == srx_proto::HOST_DISCOVERY_EVENT_TOPIC)
        .filter_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .ok()
                .and_then(|v| v.get("discovery_epoch").and_then(serde_json::Value::as_u64))
        })
        .max()
}

/// Extracts the highest `rollup_epoch` from drained `host_usage_rollup.updated` push frames.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_host_usage_rollup_updated_epoch(
    events: &[srx_proto::DaemonEventFrame],
) -> Option<u64> {
    events
        .iter()
        .filter(|ev| ev.topic == srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC)
        .filter_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .ok()
                .and_then(|v| v.get("rollup_epoch").and_then(serde_json::Value::as_u64))
        })
        .max()
}

/// Refreshes host discovery and usage rollups monotonically from pushed daemon events.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn apply_host_push_events(
    app: &mut TuiApp,
    bridge: &DaemonBridge,
    events: &[srx_proto::DaemonEventFrame],
) -> (bool, bool) {
    let mut refreshed_discovery = false;
    let mut refreshed_rollup = false;
    if let Some(push_epoch) = extract_host_discovery_updated_epoch(events) {
        let applied_epoch = app.host_discovery.as_ref().map_or(0, |d| d.discovery_epoch);
        if push_epoch > applied_epoch
            && let Ok(Some(snap)) = bridge.host_discovery_status(false)
        {
            refreshed_discovery = app.apply_host_discovery_snapshot(snap);
        }
    }
    if let Some(push_epoch) = extract_host_usage_rollup_updated_epoch(events) {
        let applied_epoch = app.host_usage_rollup.as_ref().map_or(0, |r| r.rollup_epoch);
        if push_epoch > applied_epoch
            && let Ok(Some(rollup)) = bridge.host_usage_rollup(false)
        {
            refreshed_rollup = app.apply_host_usage_rollup(rollup);
        }
    }
    (refreshed_discovery, refreshed_rollup)
}

#[cfg(test)]
mod browser_add_to_chat_tests {
    use super::*;

    fn selection(element: &str) -> srx_proto::BrowserSelectionPayload {
        srx_proto::BrowserSelectionPayload {
            profile: "default".to_owned(),
            origin: "https://example.test".to_owned(),
            frame_epoch: 1,
            element_handle: element.to_owned(),
            role: "button".to_owned(),
            text_snippet: "Buy now".to_owned(),
            screenshot_digest_hex: None,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
        }
    }

    #[test]
    fn selection_shows_in_chat_and_joins_the_next_prompt_tagged_untrusted() {
        let mut app = TuiApp::new();
        attach_browser_selection(&mut app, &selection("@e1"));
        attach_browser_selection(&mut app, &selection("@e2"));

        let chat = app.chat_lines.join("\n");
        assert!(chat.contains("SRX_UNTRUSTED_WEB_BEGIN"), "{chat}");
        assert!(chat.contains("Buy now"), "{chat}");
        assert!(app.composer.buffer.is_empty(), "slash commands must work");

        let prompt = prompt_with_browser_context(&app.browser_context, "what is this");
        assert!(prompt.ends_with("\n\nwhat is this"), "{prompt}");
        let frames = srx_proto::split_untrusted_web(&prompt)
            .into_iter()
            .filter(|s| matches!(s, srx_proto::PromptSpan::UntrustedWeb(_)))
            .count();
        assert_eq!(frames, 2, "{prompt}");
    }

    #[test]
    fn selections_over_the_send_budget_are_refused() {
        let mut app = TuiApp::new();
        let mut big = selection("@e1");
        big.text_snippet = "x".repeat(4096);
        for _ in 0..32 {
            attach_browser_selection(&mut app, &big);
        }
        let prompt = prompt_with_browser_context(&app.browser_context, "q");
        assert!(
            prompt.len() < srx_proto::MAX_PENDING_WEB_CONTEXT_BYTES + 16,
            "{}",
            prompt.len()
        );
        assert!(app.chat_lines.join("\n").contains("[browser] not added"));
    }

    #[test]
    fn prompt_without_selection_is_unchanged() {
        assert_eq!(prompt_with_browser_context(&[], "hi"), "hi");
    }

    #[test]
    fn format_live_tool_event_line_formats_start_done_denied() {
        assert_eq!(
            format_live_tool_event_line(
                r#"{"kind":"tool_start","turn":1,"call_id":"c1","name":"read","args_preview":"{\"path\":\"a.rs\"}"}"#
            ),
            Some("[tool] read {\"path\":\"a.rs\"}".to_owned())
        );
        assert_eq!(
            format_live_tool_event_line(
                r#"{"kind":"tool_done","turn":1,"call_id":"c1","name":"read","ok":true,"summary":"ok"}"#
            ),
            Some("[tool ok] read: ok".to_owned())
        );
        assert_eq!(
            format_live_tool_event_line(
                r#"{"kind":"tool_done","turn":1,"call_id":"c1","name":"exec","ok":false,"summary":"exit 1"}"#
            ),
            Some("[tool err] exec: exit 1".to_owned())
        );
        assert_eq!(
            format_live_tool_event_line(
                r#"{"kind":"tool_denied","turn":1,"call_id":"c2","name":"write","reason":"blocked\u202E\nnow"}"#
            ),
            Some("[tool denied] write: blocked now".to_owned())
        );
        assert_eq!(format_live_tool_event_line(r#"{"kind":"other"}"#), None);
    }

    /// Serves `rows` as the chat list on `client.sock` in `state_dir`.
    #[cfg(unix)]
    fn serve_chat_list(
        state_dir: &Path,
        rows: std::sync::Arc<std::sync::Mutex<Vec<srx_proto::ChatSessionRecord>>>,
    ) {
        use srx_proto::{
            CMD_CHAT_SESSION_LIST, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
        };
        let listener = std::os::unix::net::UnixListener::bind(state_dir.join("client.sock"))
            .unwrap_or_else(|e| panic!("bind: {e}"));
        std::thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut rx = StreamSeqTracker::new();
            let _ = read_wire_frame(&mut s, true, &mut rx);
            let mut hello = vec![srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8];
            hello.extend_from_slice(&[3u8; 32]);
            hello.extend_from_slice(&[0u8, 0u8]);
            let reply = |s: &mut std::os::unix::net::UnixStream, kind, body_bytes, seq| {
                let env = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind,
                    body_bytes,
                    ext_bytes: Vec::new(),
                };
                let flags = FrameFlags::empty();
                write_wire_frame(s, SocketPlane::Client, flags, seq, &env, seq == 0)
            };
            let _ = reply(&mut s, KIND_SERVER_HELLO, hello, 0);
            let _ = read_wire_frame(&mut s, true, &mut rx);
            let mut seq = 1u64;
            while let Ok((_, req)) = read_wire_frame(&mut s, false, &mut rx) {
                let body = if req.kind == CMD_CHAT_SESSION_LIST {
                    let rows = rows.lock().unwrap_or_else(|e| e.into_inner());
                    serde_json::to_vec(&*rows).unwrap_or_default()
                } else {
                    b"[]".to_vec()
                };
                if reply(&mut s, req.kind, body, seq).is_err() {
                    break;
                }
                seq += 1;
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn first_chat_of_a_repo_does_not_join_the_chat_of_another_repo() {
        let dir = std::env::temp_dir().join(format!("srx-tui-repo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chat = |id: &str, repo: &str, answer: &str| {
            let sess_dir = dir.join("cuj1").join(id);
            let _ = std::fs::create_dir_all(&sess_dir);
            let _ = std::fs::write(sess_dir.join("stream.txt"), answer);
            srx_proto::ChatSessionRecord {
                session_id: id.to_owned(),
                parent_session_id: None,
                repo_id: repo.to_owned(),
                title: String::new(),
                agent_mode: "Build".to_owned(),
                autonomy_mode: String::new(),
                sandbox_tier: String::new(),
                egress_tier: String::new(),
                tainted: false,
                archived: false,
                created_ns: 1,
                updated_ns: 1,
                worktree_id: None,
                terminal_session_id: None,
                browser_profile_id: None,
            }
        };
        let rows = std::sync::Arc::new(std::sync::Mutex::new(vec![chat(
            "sess-a",
            "/work/a",
            "answer in a",
        )]));
        serve_chat_list(&dir, std::sync::Arc::clone(&rows));

        // `srxd` has not created the chat for `/work/b` yet.
        let mut app = TuiApp::new();
        app.chat_lines.clear();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.live_chat = Some(crate::app::LiveChatWait {
            session_id: String::new(),
            repo_id: Some("/work/b".to_owned()),
            baseline: None,
            turn_started: false,
            shown: 0,
            streamed_text: String::new(),
            events_baseline: None,
            events_started: false,
            events_shown: 0,
            assistant_line_open: false,
            prompt: String::new(),
            workspace_root: None,
            retried_restart: false,
            rx,
        });
        let bridge = DaemonBridge::new(dir.clone());
        let _ = poll_live_chat(&mut app, Some(&bridge));
        assert_eq!(app.active_chat_session_id, None);
        assert!(app.chat_lines.is_empty(), "{:?}", app.chat_lines);

        rows.lock().unwrap_or_else(|e| e.into_inner()).push(chat(
            "sess-b",
            "/work/b",
            "answer in b",
        ));
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(app.active_chat_session_id.as_deref(), Some("sess-b"));
        assert_eq!(app.chat_lines, vec!["answer in b".to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_live_chat_interleaves_tool_events_without_corrupting_assistant_stream() {
        let dir = std::env::temp_dir().join(format!("srx-tui-live-tools-{}", std::process::id()));
        let sess_dir = dir.join("cuj1").join("sess-tools");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&sess_dir);
        let stream_path = sess_dir.join("stream.txt");
        let events_path = sess_dir.join("events.jsonl");

        let mut app = TuiApp::new();
        app.chat_lines.clear();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.live_chat = Some(crate::app::LiveChatWait {
            session_id: "sess-tools".to_owned(),
            repo_id: None,
            baseline: None,
            turn_started: false,
            shown: 0,
            streamed_text: String::new(),
            events_baseline: None,
            events_started: false,
            events_shown: 0,
            assistant_line_open: false,
            prompt: String::new(),
            workspace_root: None,
            retried_restart: false,
            rx,
        });
        let bridge = DaemonBridge::new(dir.clone());

        let _ = std::fs::write(&stream_path, "Checking");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(app.chat_lines, vec!["Checking".to_owned()]);

        let ev1 = "{\"kind\":\"tool_start\",\"turn\":1,\"call_id\":\"c1\",\"name\":\"read\",\"args_preview\":\"src/lib.rs\"}\n";
        let partial = "{\"kind\":\"tool_done\",\"turn\":1,\"call_id\":\"c1\"";
        let _ = std::fs::write(&events_path, format!("{ev1}{partial}"));
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(
            app.chat_lines,
            vec!["Checking".to_owned(), "[tool] read src/lib.rs".to_owned()]
        );

        let _ = std::fs::write(&stream_path, "Checking done.");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(
            app.chat_lines,
            vec![
                "Checking".to_owned(),
                "[tool] read src/lib.rs".to_owned(),
                " done.".to_owned(),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streamed_text_stays_in_its_entry_when_a_notice_follows() {
        let dir = std::env::temp_dir().join(format!("srx-tui-live-notice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sess_dir = dir.join("cuj1").join("sess-notice");
        let _ = std::fs::create_dir_all(&sess_dir);
        let stream = |text: &str| {
            let _ = std::fs::write(sess_dir.join("stream.txt"), text);
        };
        let bridge = DaemonBridge::new(dir.clone());
        let mut app = TuiApp::new();
        app.chat_lines.clear();
        app.active_chat_session_id = Some("sess-notice".to_owned());
        start_live_chat(&mut app, &bridge, None, "count");
        // No `srxd` runs here, so a channel that stays open stands for the running turn.
        let (_tx, rx) = std::sync::mpsc::channel();
        if let Some(live) = app.live_chat.as_mut() {
            live.rx = rx;
        }

        stream("one");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        stream("one two");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(app.chat_lines, ["one two"]);

        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let _ = handle_key_event(&mut app, esc, &PathRedactionContext::default(), None, None);
        app.push_chat_line("> more");
        stream("one two three");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(
            app.chat_lines,
            ["one two three", "Quick Check skipped.", "> more"]
        );

        // Old entries leave the front of a full chat; the text must still find its entry.
        for i in 0..253 {
            app.push_chat_line(&format!("notice {i}"));
        }
        assert_eq!(app.chat_lines.len(), 256);
        stream("one two three four");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(app.chat_lines[0], "one two three four");

        // The entry is gone: the rest starts a new one and does not change a notice.
        app.push_chat_line("last notice");
        stream("one two three four five");
        assert!(poll_live_chat(&mut app, Some(&bridge)));
        assert_eq!(app.chat_lines[254..], ["last notice", " five"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn context_overlay_closes_on_esc_and_populates_tokens_and_agent_updates_mode() {
        let mut app = TuiApp::new();
        app.context_overlay.visible = true;
        let ctx = PathRedactionContext::default();
        let action = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &ctx,
            Some(Path::new(".")),
            None,
        );
        assert!(matches!(action, TuiLoopAction::Continue));
        assert!(!app.context_overlay.visible);

        // Fallback to chat lines when usage is absent/zero.
        app.chat_lines = vec!["hello world".to_owned(), "second line".to_owned()];
        refresh_context_overlay(&mut app, None);
        assert!(app.context_overlay.total_tokens() > 0);

        // Usage tokens override fallback when non-zero.
        app.usage = Some(srx_proto::UsageSummaryResp {
            active_model: "local".to_owned(),
            prompt_tokens: 120,
            completion_tokens: 45,
            total_usd_micros: 0,
            task_usd_cap_micros: 0,
            campaign_usd_cap_micros: 0,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "closed".to_owned(),
        });
        refresh_context_overlay(&mut app, None);
        assert_eq!(app.context_overlay.total_tokens(), 165);

        // apply_agent_mode_reply updates active_mode and preserves active_chat_session_id.
        app.active_mode = "Plan".to_owned();
        app.active_chat_session_id = Some("sess-existing".to_owned());
        let record = srx_proto::ChatSessionRecord {
            session_id: "sess-existing".to_owned(),
            parent_session_id: None,
            repo_id: "repo".to_owned(),
            title: "t".to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        apply_agent_mode_reply(&mut app, "Build", &record);
        assert_eq!(app.active_mode, "Build");
        assert_eq!(app.active_chat_session_id.as_deref(), Some("sess-existing"));
    }

    #[test]
    fn extract_host_discovery_updated_epoch_returns_max_valid_epoch() {
        let frames = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: "quota.updated".to_owned(),
                payload_json: r#"{"discovery_epoch":99}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":3,"probe_stage":"LocalReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 3,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":7,"probe_stage":"FullReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 4,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"not-json"#.to_owned(),
            },
        ];
        assert_eq!(extract_host_discovery_updated_epoch(&frames), Some(7));
        assert_eq!(extract_host_discovery_updated_epoch(&frames[..1]), None);

        let rollup_frames = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":2,"files_tracked":1,"provider_count":1}"#
                        .to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":6,"files_tracked":3,"provider_count":2}"#
                        .to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 3,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json: "bad-json".to_owned(),
            },
        ];
        assert_eq!(
            extract_host_usage_rollup_updated_epoch(&rollup_frames),
            Some(6)
        );
        assert_eq!(extract_host_usage_rollup_updated_epoch(&frames[..1]), None);
    }

    #[cfg(unix)]
    #[test]
    fn host_push_events_refresh_monotonically_and_skip_stale_epochs() {
        use srx_proto::{
            EXT_CAP_HOST_DISCOVERY_V1, EXT_CAP_HOST_USAGE_ROLLUP_V1, EXT_TAG_CAP_EXT_V2,
            ExtTlvEntry, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, ServerHello,
            SocketPlane, StreamSeqTracker, encode_cap_ext_v2, encode_ext_tlv, read_wire_frame,
            write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-tui-host-push-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        let discovery_calls = Arc::new(AtomicUsize::new(0));
        let rollup_calls = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&discovery_calls);
        let rc = Arc::clone(&rollup_calls);

        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut recv_seq = StreamSeqTracker::new();
                if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                    continue;
                }
                let ext =
                    encode_cap_ext_v2(&[EXT_CAP_HOST_DISCOVERY_V1, EXT_CAP_HOST_USAGE_ROLLUP_V1])
                        .and_then(|value| {
                            encode_ext_tlv(&[ExtTlvEntry {
                                tag: EXT_TAG_CAP_EXT_V2,
                                flags: 0,
                                value,
                            }])
                        })
                        .unwrap_or_default();
                let sh = ServerHello {
                    negotiated: ProtoVersion::CURRENT,
                    daemon_nonce: [9u8; 32],
                    requires_reconnect_mac: false,
                    session_caps: 0,
                };
                let sh_env = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                    ext_bytes: ext,
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh_env,
                    true,
                );
                let _ = read_wire_frame(&mut stream, true, &mut recv_seq);
                let mut send_seq = 1u64;
                if let Ok((_, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                    let body = match env.kind {
                        srx_proto::CMD_HOST_DISCOVERY_STATUS => {
                            dc.fetch_add(1, Ordering::SeqCst);
                            serde_json::to_vec(&srx_proto::HostDiscoveryStatusResp {
                                discovery_epoch: 4,
                                probe_stage: srx_proto::ProbeStage::FullReady,
                                debounced: false,
                                retry_after_ms: 0,
                                defaults: srx_proto::HostDetectedDefaultsDto::default(),
                                accounts: Vec::new(),
                                diagnostics: srx_proto::HostDiscoveryDiagnostics::default(),
                            })
                            .unwrap_or_default()
                        }
                        srx_proto::CMD_HOST_USAGE_ROLLUP => {
                            rc.fetch_add(1, Ordering::SeqCst);
                            serde_json::to_vec(&srx_proto::HostUsageRollupResp {
                                enabled: true,
                                rollup_epoch: 6,
                                ..srx_proto::HostUsageRollupResp::default()
                            })
                            .unwrap_or_default()
                        }
                        _ => b"{}".to_vec(),
                    };
                    let resp = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: env.kind,
                        body_bytes: body,
                        ext_bytes: Vec::new(),
                    };
                    let _ = write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        send_seq,
                        &resp,
                        false,
                    );
                    send_seq = send_seq.saturating_add(1);
                }
                let _ = send_seq;
            }
        });

        let bridge = DaemonBridge::new(dir.clone());
        let mut app = TuiApp::new();
        let events = vec![
            srx_proto::DaemonEventFrame {
                seq: 1,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":4,"probe_stage":"FullReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 2,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":6,"files_tracked":1,"provider_count":1}"#
                        .to_owned(),
            },
        ];
        assert_eq!(
            apply_host_push_events(&mut app, &bridge, &events),
            (true, true)
        );
        assert_eq!(discovery_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rollup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            app.host_discovery.as_ref().map(|d| d.discovery_epoch),
            Some(4)
        );
        assert_eq!(
            app.host_usage_rollup.as_ref().map(|r| r.rollup_epoch),
            Some(6)
        );

        // Stale or equal epochs trigger zero RPCs.
        let stale = vec![
            srx_proto::DaemonEventFrame {
                seq: 3,
                topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                payload_json: r#"{"discovery_epoch":4,"probe_stage":"FullReady"}"#.to_owned(),
            },
            srx_proto::DaemonEventFrame {
                seq: 4,
                topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                payload_json:
                    r#"{"enabled":true,"rollup_epoch":5,"files_tracked":1,"provider_count":1}"#
                        .to_owned(),
            },
        ];
        assert_eq!(
            apply_host_push_events(&mut app, &bridge, &stale),
            (false, false)
        );
        assert_eq!(discovery_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rollup_calls.load(Ordering::SeqCst), 1);

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_creates_fresh_session_and_export_writes_valid_snapshot() {
        let mut app = TuiApp::new();
        app.active_chat_session_id = Some("old-session".to_owned());
        let (_tx, rx) = std::sync::mpsc::channel();
        app.live_chat = Some(crate::app::LiveChatWait {
            session_id: "old-session".to_owned(),
            repo_id: None,
            baseline: None,
            turn_started: false,
            shown: 0,
            streamed_text: String::new(),
            events_baseline: None,
            events_started: false,
            events_shown: 0,
            assistant_line_open: false,
            prompt: String::new(),
            workspace_root: None,
            retried_restart: false,
            rx,
        });
        let record = srx_proto::ChatSessionRecord {
            session_id: "new-session-id".to_owned(),
            parent_session_id: None,
            repo_id: "repo".to_owned(),
            title: String::new(),
            agent_mode: "Plan".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        apply_cleared_session(&mut app, &record);
        assert!(app.live_chat.is_none());
        assert_eq!(
            app.active_chat_session_id.as_deref(),
            Some("new-session-id")
        );
        assert_eq!(app.active_mode, "Plan");

        let dir = std::env::temp_dir().join(format!("srx-tui-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let exp = srx_proto::ChatSessionExportResp {
            schema_version: 1,
            sanitized: true,
            session: record,
            nodes: Vec::new(),
            sha256_hex: "a".repeat(64),
        };
        let written = write_tui_session_export(Some(&dir), "out.json", "abcdef12-3456", &exp);
        let path = match written {
            Ok(p) => p,
            Err(e) => panic!("expected export write to succeed: {e}"),
        };
        assert_eq!(path, dir.join("out.json"));
        let raw = std::fs::read(&path).unwrap_or_default();
        let parsed: srx_proto::ChatSessionExportResp =
            serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse export: {e}"));
        assert!(validate_tui_session_import(&parsed).is_ok());

        let def_path = match write_tui_session_export(Some(&dir), "", "abcdef12-3456", &exp) {
            Ok(p) => p,
            Err(e) => panic!("expected default export write: {e}"),
        };
        assert_eq!(def_path, dir.join("srx-export-abcdef12.json"));
        assert!(def_path.exists());

        assert!(write_tui_session_export(Some(&dir), "../escape.json", "abcdef12", &exp).is_err());
        #[cfg(unix)]
        {
            let target = dir.join("real.json");
            let _ = std::fs::write(&target, "{}");
            let link = dir.join("link.json");
            let _ = std::os::unix::fs::symlink(&target, &link);
            assert!(write_tui_session_export(Some(&dir), "link.json", "abcdef12", &exp).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tab_toggles_build_and_plan_in_minimal_layout_and_switches_pane_in_full() {
        let mut app = TuiApp::new();
        assert_eq!(app.layout_mode, LayoutMode::Minimal);
        assert_eq!(app.active_mode, "Build");
        assert_eq!(app.active_pane, crate::app::TuiPane::ChatPty);
        let ctx = PathRedactionContext::default();

        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert_eq!(app.active_mode, "Plan");
        assert_eq!(app.active_pane, crate::app::TuiPane::ChatPty);

        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert_eq!(app.active_mode, "Build");
        assert_eq!(app.active_pane, crate::app::TuiPane::ChatPty);

        let mut full_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        assert_eq!(full_app.active_pane, crate::app::TuiPane::ChatPty);
        assert_eq!(
            handle_key_event(
                &mut full_app,
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert_ne!(full_app.active_pane, crate::app::TuiPane::ChatPty);
        assert_eq!(full_app.active_mode, "Build");
    }

    #[test]
    fn tab_completes_workspace_file_mentions() {
        let mut app = TuiApp::new();
        app.workspace_files = vec!["src/main.rs".to_owned(), "Cargo.toml".to_owned()];
        app.composer.buffer = "inspect @src/m".to_owned();
        let ctx = PathRedactionContext::default();

        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert_eq!(app.composer.buffer, "inspect @src/main.rs ");
        assert_eq!(app.active_mode, "Build");
        assert_eq!(app.active_pane, crate::app::TuiPane::ChatPty);
    }

    #[test]
    fn is_daemon_disconnected_error_detects_refused_and_missing_socket() {
        assert!(super::is_daemon_disconnected_error(
            "cannot connect to srxd at /tmp/client.sock: Connection refused (os error 61)"
        ));
        assert!(super::is_daemon_disconnected_error(
            "No such file or directory (os error 2)"
        ));
        assert!(super::is_daemon_disconnected_error("Broken pipe"));
        assert!(!super::is_daemon_disconnected_error(
            "HTTP 404 model not found"
        ));
    }

    #[test]
    fn poll_live_chat_restores_prompt_to_composer_when_daemon_recovery_fails() {
        let mut app = TuiApp::new();
        app.composer.buffer.clear();
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Err(
            "cannot connect to srxd at /tmp/missing/client.sock: Connection refused".to_owned(),
        ));
        app.live_chat = Some(crate::app::LiveChatWait {
            session_id: "sess-1".to_owned(),
            repo_id: None,
            baseline: None,
            turn_started: false,
            shown: 0,
            streamed_text: String::new(),
            events_baseline: None,
            events_started: false,
            events_shown: 0,
            assistant_line_open: false,
            prompt: "restore my draft".to_owned(),
            workspace_root: None,
            retried_restart: true,
            rx,
        });
        assert!(super::poll_live_chat(&mut app, None));
        assert!(app.live_chat.is_none());
        assert_eq!(app.composer.buffer, "restore my draft");
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[chat error] cannot connect to srxd"))
        );
    }

    #[test]
    fn tui_sublime_wave7c_live_find_replace_goto_and_cursor_navigation() {
        let mut app = TuiApp::new();
        app.layout_mode = LayoutMode::Full;
        app.active_pane = crate::app::TuiPane::Editor;
        app.editor = crate::editor::TuiEditorState::open_text(
            "src/demo.rs",
            "  alpha beta\nalpha gamma\n  delta\nalpha end",
        );
        let ctx = PathRedactionContext::default();

        // Ctrl+F -> search-as-you-type -> Enter/Shift+Enter cycle -> Alt+Enter Find All multi-cursors.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Find
        );
        for ch in "alpha".chars() {
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
                &ctx,
                None,
                None,
            );
        }
        assert_eq!(app.editor.find_query, "alpha");
        assert_eq!(app.editor.find_matches().len(), 3);
        assert_eq!(app.editor.find_match_index, 0);
        assert_eq!(app.editor.status_message, "Find: 1/3");

        // Render active Find bar and verify status text is present.
        let backend = ratatui::backend::TestBackend::new(120, 30);
        let mut term = ratatui::Terminal::new(backend).expect("terminal");
        term.draw(|f| crate::render::render_app(f, &app))
            .expect("draw");
        let rendered = term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect::<String>();
        assert!(rendered.contains("Find [ACTIVE] (1/3)"));
        assert!(rendered.contains("Alt+Enter:All"));

        // Enter -> next match (2/3), Shift+Enter -> prev match (1/3).
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.find_match_index, 1);
        assert_eq!(app.editor.status_message, "Find: 2/3");
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.find_match_index, 0);

        // Alt+Enter turns all 3 matches into multi-cursors and returns to Normal mode.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Normal
        );
        assert_eq!(app.editor.session.cursors.selections.len(), 3);

        // Collapse cursors with Esc, test Replace single and Replace All via Ctrl+H.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.session.cursors.selections.len(), 1);
        app.editor.find_query = "alpha".to_owned();
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('h'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Replace
        );
        for ch in "omega".chars() {
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
                &ctx,
                None,
                None,
            );
        }
        // Enter replaces one occurrence.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.text().matches("omega").count(), 1);
        assert_eq!(app.editor.text().matches("alpha").count(), 2);
        // Alt+Enter replaces all remaining occurrences and closes bar.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Normal
        );
        assert_eq!(app.editor.text().matches("omega").count(), 3);
        assert_eq!(app.editor.text().matches("alpha").count(), 0);

        // Ctrl+G -> "3" -> Enter jumps to line 3 (0-based line 2).
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Goto
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.current_line(), 2);
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Normal
        );

        // Smart Home / Shift+End / Tab indent / Shift+Tab outdent.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::End, KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert!(app.editor.has_non_empty_selection());
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert!(
            app.editor
                .text()
                .lines()
                .nth(2)
                .is_some_and(|l| l.starts_with("    "))
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            &ctx,
            None,
            None,
        );
        assert!(
            app.editor
                .text()
                .lines()
                .nth(2)
                .is_some_and(|l| l.starts_with("  delta"))
        );
        // Smart Home moves to col 2 (first non-whitespace), then again to col 0.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        let head1 = app.editor.session.cursors.selections[0].head.0;
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        let head2 = app.editor.session.cursors.selections[0].head.0;
        assert_eq!(head1.saturating_sub(head2), 2);
        // Right/Down cursor movement.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.session.cursors.selections[0].head.0, head2 + 1);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.editor.current_line(), 3);

        // SafetyCapsuleLock (Alt+A) still preempts active Find bar.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Find
        );
        app.approval_modal = Some(crate::app::ApprovalModal::new(srx_proto::ApprovalCard {
            request_id: [1u8; 16],
            session_id: srx_proto::SessionId([2u8; 16]),
            worktree_label: "wt-wave7c".to_owned(),
            agent_label: "agent-1".to_owned(),
            action_digest: srx_proto::ContentDigest([3u8; 32]),
            challenge_nonce: [4u8; 32],
            card_display_digest: srx_proto::Sha256Digest([5u8; 32]),
            determining_policy_ids: vec!["inv-5".to_owned()],
            scope_summary: "test approval".to_owned(),
            command_preview: "echo hi".to_owned(),
            diff_hunks: Vec::new(),
            impacted_file_count: 1,
            impacted_symbol_count: 0,
            top_impacted_paths: vec!["src/demo.rs".to_owned()],
            action_risk: 1,
            reversible: true,
            tainted: false,
            session_scope_eligible: false,
            prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
            arming_deadzone_ms: 0,
            expires_ns: 9_999_999_999,
        }));
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::ALT),
            &ctx,
            None,
            None,
        );
        assert!(app.approval_modal.as_ref().is_some_and(|m| m.minimized));
        assert_eq!(
            app.editor.input_mode,
            crate::editor::TuiEditorInputMode::Find
        );

        // Read-only LargeFileMode blocks replace fail-closed.
        let big = "a".repeat((crate::editor::TUI_MAX_EDITABLE_BYTES as usize) + 16);
        let mut large_ed = crate::editor::TuiEditorState::open_text("big.log", &big);
        large_ed.find_query = "a".to_owned();
        large_ed.replace_text = "b".to_owned();
        assert!(large_ed.is_large_file_mode());
        assert!(large_ed.find_matches().is_empty());
        assert!(large_ed.replace_current_find_match().is_err());
    }

    #[test]
    fn tui_startup_options_apply_mode_model_and_resolve_session_or_workspace_continue() {
        let mk_row = |id: &str, repo: &str, mode: &str| srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: repo.to_owned(),
            title: String::new(),
            agent_mode: mode.to_owned(),
            autonomy_mode: "PairXp".to_owned(),
            sandbox_tier: "Tier2OsSandbox".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 1,
            updated_ns: 1,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        let rows = vec![
            mk_row("sess-other-repo", "/repo/other", "Build"),
            mk_row("sess-alpha-01", "/repo/app", "Plan"),
            mk_row("sess-beta-02", "/repo/app", "Explore"),
        ];

        let mut app = TuiApp::new();
        let mode_opts = TuiRunOptions {
            initial_mode: Some("plan".to_owned()),
            initial_model: Some("claude-sonnet-4-5".to_owned()),
            ..TuiRunOptions::default()
        };
        apply_tui_startup_options(&mut app, &mode_opts, None, None);
        assert_eq!(app.active_mode, "Plan");
        assert_eq!(app.active_model, "claude-sonnet-4-5");

        let exact = TuiRunOptions {
            initial_session_id: Some("SESS-ALPHA-01".to_owned()),
            ..TuiRunOptions::default()
        };
        assert_eq!(
            resolve_tui_startup_session(&rows, &exact, Some("/repo/app"))
                .map(|r| r.session_id.as_str()),
            Some("sess-alpha-01")
        );

        let prefix = TuiRunOptions {
            initial_session_id: Some("sess-beta".to_owned()),
            ..TuiRunOptions::default()
        };
        assert_eq!(
            resolve_tui_startup_session(&rows, &prefix, Some("/repo/app"))
                .map(|r| r.session_id.as_str()),
            Some("sess-beta-02")
        );

        let missing = TuiRunOptions {
            initial_session_id: Some("sess-missing".to_owned()),
            ..TuiRunOptions::default()
        };
        assert!(resolve_tui_startup_session(&rows, &missing, Some("/repo/app")).is_none());

        let cont = TuiRunOptions {
            continue_last: true,
            ..TuiRunOptions::default()
        };
        assert_eq!(
            resolve_tui_startup_session(&rows, &cont, Some("/repo/app"))
                .map(|r| r.session_id.as_str()),
            Some("sess-alpha-01")
        );
    }

    #[test]
    fn init_slash_command_builds_agents_md_prompt_and_handles_offline_cleanly() {
        let base_prompt = build_init_agents_md_prompt("");
        assert!(base_prompt.contains("AGENTS.md"));
        assert!(!base_prompt.contains("Additional focus:"));

        let focused = build_init_agents_md_prompt("focus on Rust crates");
        assert!(focused.contains("AGENTS.md"));
        assert!(focused.contains("Additional focus: focus on Rust crates"));

        let mut app = TuiApp::new();
        app.composer.buffer = "/init".to_owned();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[init] Offline: connect with `--state-dir <path>`.")),
            "expected offline /init guidance line, got: {:?}",
            app.chat_lines
        );
    }

    #[test]
    fn wave43_roam_slash_command_opens_overlay_and_keys_navigate_tabs() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.roam.workspace.places.push(srx_proto::RoamPlaceDto {
            place_id: "project-a".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: srx_proto::RoamPlaceKind::Project,
            title: "Project A".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        });

        assert_eq!(
            dispatch_submitted_line(&mut app, "/roam", &ctx, None, None),
            TuiLoopAction::Continue
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Places)
        );

        // Select next Place with j, toggle All/Content with a, cycle mode with m.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.roam.workspace.active_place_id, "project-a");
        assert!(!app.roam.workspace.show_all_things);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert!(app.roam.workspace.show_all_things);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.settings_model.roam_chat_mode_default, "people");
        assert_eq!(
            app.roam.workspace.chat_mode,
            srx_proto::RoamChatMode::People
        );

        // Tab / Right / Left / 1-6 switch tabs cleanly without leaking into composer.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Steps)
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Info)
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.roam.workspace.active_info_tab,
            srx_kit::roam::RoamSessionInfoTab::Trace
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Inbox)
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Left, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Info)
        );
        assert!(app.composer.buffer.is_empty());

        // Esc closes overlay.
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.overlay, crate::app::TuiOverlay::None);

        // Direct `/roam info` opens Info tab even offline.
        assert_eq!(
            dispatch_submitted_line(&mut app, "/roam info", &ctx, None, None),
            TuiLoopAction::Continue
        );
        assert_eq!(
            app.overlay,
            crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Info)
        );
    }

    #[test]
    fn custom_command_slash_dispatches_offline_and_autocompletes() {
        let mut app = TuiApp::new();
        app.discovered_commands
            .push(crate::antigravity::CustomCommandTemplate {
                slug: "review-pr".to_owned(),
                command: "/review-pr".to_owned(),
                description: "Review a PR".to_owned(),
                agent: Some("Plan".to_owned()),
                body: "Review $ARGUMENTS.".to_owned(),
            });
        let ctx = PathRedactionContext::default();

        app.composer.buffer = "/review-".to_owned();
        app.composer.slash_popup_open = true;
        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert_eq!(app.composer.buffer, "/review-pr ");

        app.composer.buffer = "/review-pr src/lib.rs".to_owned();
        assert_eq!(
            handle_key_event(
                &mut app,
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &ctx,
                None,
                None,
            ),
            TuiLoopAction::Continue
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[cmd] /review-pr requires a live daemon")),
            "expected custom command offline line, got: {:?}",
            app.chat_lines
        );
        assert!(
            app.chat_lines
                .iter()
                .all(|l| !l.contains("Unknown command")),
            "custom command must not fall through to unknown command"
        );
    }

    #[test]
    fn wave47_roam_overlay_interactive_inbox_plugins_and_docs_keys() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        app.roam.workspace.inbox.push(srx_proto::RoamInboxItemDto {
            request_id: "r1".to_owned(),
            session_id: "s1".to_owned(),
            place_id: "global".to_owned(),
            kind: srx_proto::RoamRequestKind::Question,
            title: "Approve one?".to_owned(),
            detail_json: String::new(),
            status: "pending".to_owned(),
            created_ns: 0,
            resolved_ns: None,
        });
        app.roam.workspace.inbox.push(srx_proto::RoamInboxItemDto {
            request_id: "r2".to_owned(),
            session_id: "s1".to_owned(),
            place_id: "global".to_owned(),
            kind: srx_proto::RoamRequestKind::Question,
            title: "Decline two?".to_owned(),
            detail_json: String::new(),
            status: "pending".to_owned(),
            created_ns: 0,
            resolved_ns: None,
        });
        app.roam.plugins.push(srx_proto::RoamPluginRowDto {
            name: "core-req".to_owned(),
            title: "Core".to_owned(),
            required: true,
            enabled: true,
            verdict: srx_proto::RoamPluginVerdict::Active,
            ..srx_proto::RoamPluginRowDto::default()
        });
        app.roam.plugins.push(srx_proto::RoamPluginRowDto {
            name: "opt-one".to_owned(),
            title: "Optional".to_owned(),
            required: false,
            enabled: true,
            verdict: srx_proto::RoamPluginVerdict::Active,
            ..srx_proto::RoamPluginRowDto::default()
        });
        app.roam.docs = Some(srx_proto::RoamDocsResp {
            docs: vec![srx_proto::RoamDocSummaryDto {
                id: "roam.plugins".to_owned(),
                title: "Plugins".to_owned(),
                description: "Guide".to_owned(),
                state: "ready".to_owned(),
            }],
            headings: vec!["# Plugins".to_owned()],
            body: "Full guide".to_owned(),
        });

        // Inbox: y approves r1, j selects r2, n declines r2.
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Inbox);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.roam.workspace.inbox[0].status, "submitted");
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.roam.workspace.inbox[1].status, "declined");

        // Plugins: required refuses toggle off; optional toggles cleanly.
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Plugins);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert!(app.roam.plugins[0].enabled);
        assert!(
            app.roam
                .last_notice
                .as_deref()
                .is_some_and(|n| n.contains("cannot be disabled"))
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert!(!app.roam.plugins[1].enabled);

        // Docs: Enter opens, o toggles outline, Backspace returns to index.
        app.overlay = crate::app::TuiOverlay::Roam(crate::app::RoamOverlayTab::Docs);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.roam.active_doc_id.as_deref(), Some("roam.plugins"));
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert!(app.roam.active_doc_outline);
        handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.roam.active_doc_id, None);
        assert!(!app.roam.active_doc_outline);
    }

    #[test]
    fn todos_slash_command_handles_offline_and_reads_session_todos() -> std::io::Result<()> {
        let mut offline = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            dispatch_submitted_line(&mut offline, "/todos", &ctx, None, None),
            TuiLoopAction::Continue
        );
        assert!(
            offline
                .chat_lines
                .iter()
                .any(|l| l.contains("[todos] Offline: connect with `--state-dir <path>`."))
        );

        let base = std::env::temp_dir().join(format!(
            "srx-tui-cmd-todos-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sid = "sess_todos_live";
        let dir = base.join("cuj1").join(sid);
        std::fs::create_dir_all(&dir)?;
        let secret = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef";
        std::fs::write(
            dir.join("todos.json"),
            format!(r#"[{{"content":"Ship {secret}","status":"in_progress"}}]"#),
        )?;

        let bridge = DaemonBridge::new(base.clone());
        let mut app = TuiApp::new();
        app.active_chat_session_id = Some(sid.to_owned());
        assert_eq!(
            dispatch_submitted_line(&mut app, "/todos", &ctx, None, Some(&bridge)),
            TuiLoopAction::Continue
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[todos] 1 item(s)"))
        );
        assert!(app.chat_lines.iter().any(|l| l.contains("[~] Ship ")));
        assert!(
            app.chat_lines.iter().all(|l| !l.contains(secret)),
            "/todos output must scrub secrets"
        );

        std::fs::remove_dir_all(&base)?;
        Ok(())
    }
}
