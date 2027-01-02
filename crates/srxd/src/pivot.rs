//! Fenced session pivot between Chat-UI and interactive `srx-pty --resume` (`#1488`).

use crate::opencode::{StoredNodePayload, parse_uuid16};
use crate::{DaemonError, DaemonRuntime, HookStatusUpdate};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    ChatSessionIdReq, MAX_PIVOT_TRANSCRIPT_BYTES, PIVOT_OSC7501_FALLBACK_NS, SessionKillReq,
    SessionOsc7501UpdateReq, SessionOsc7501UpdateResp, SessionPivotMode, SessionPivotReq,
    SessionPivotResp, SessionPivotSignal, SessionPivotStatusResp, SessionReadReq, SessionSpawnReq,
};
use srx_sys::{OsClock, SystemClock};
use std::path::PathBuf;

const MAX_TRACKED_PIVOT_SESSIONS: usize = 1024;
const MAX_PROVIDER_SESSION_ID_BYTES: usize = 128;
const MAX_STATUS_STATE_BYTES: usize = 64;

/// Per-session fencing token and dual-channel pivot state tracked in `srxd`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionPivotState {
    pub(crate) mode: SessionPivotMode,
    pub(crate) provider_session_id: Option<String>,
    pub(crate) fence_token: u64,
    pub(crate) pty_session_id: Option<String>,
    pub(crate) osc7501_state: Option<(String, i64)>,
}

fn validate_status_state(raw: &str, label: &str) -> Result<String, DaemonError> {
    if raw.is_empty()
        || raw.len() > MAX_STATUS_STATE_BYTES
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DaemonError::BadRequest(format!("invalid {label} state")));
    }
    Ok(raw.to_owned())
}

fn validate_provider_session_id(raw: &str) -> Result<String, DaemonError> {
    if raw.is_empty()
        || raw.len() > MAX_PROVIDER_SESSION_ID_BYTES
        || raw.starts_with('-')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(DaemonError::BadRequest(
            "provider_session_id must be 1..=128 ASCII [A-Za-z0-9._:-] without a leading '-'"
                .to_owned(),
        ));
    }
    Ok(raw.to_owned())
}

/// Resolves effective agent state preferring fresh hooks over `OSC 7501` after `120 s` silence.
pub(crate) fn resolve_dual_channel_state(
    hook: Option<&HookStatusUpdate>,
    osc: Option<&(String, i64)>,
    now_ns: i64,
) -> (String, SessionPivotSignal) {
    if let Some(h) = hook
        && now_ns >= h.recorded_ns
        && now_ns.saturating_sub(h.recorded_ns) < PIVOT_OSC7501_FALLBACK_NS
    {
        return (h.state.clone(), SessionPivotSignal::Hook);
    }
    if let Some((osc_state, _)) = osc {
        return (osc_state.clone(), SessionPivotSignal::Osc7501Fallback);
    }
    if hook.is_some() {
        return ("stale_hook".to_owned(), SessionPivotSignal::Osc7501Fallback);
    }
    ("unknown".to_owned(), SessionPivotSignal::Hook)
}

fn is_idle_turn_boundary(state: &str) -> bool {
    matches!(
        state.to_ascii_lowercase().as_str(),
        "idle" | "waiting_input" | "turn_complete" | "ready"
    )
}

fn resolve_default_srx_pty_program() -> String {
    if let Ok(exe) = std::env::current_exe() {
        let bin_name = if cfg!(windows) {
            "srx-pty.exe"
        } else {
            "srx-pty"
        };
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join(bin_name);
            if candidate.is_file() {
                return candidate.display().to_string();
            }
        }
    }
    PathBuf::from("srx-pty").display().to_string()
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn signal_label(signal: SessionPivotSignal) -> &'static str {
    match signal {
        SessionPivotSignal::Hook => "hook",
        SessionPivotSignal::Osc7501Fallback => "osc7501_fallback",
    }
}

impl DaemonRuntime {
    /// Returns `true` when `sid` is currently pivoted into interactive `srx-pty --resume`.
    pub fn is_session_pivoted_to_pty(&self, sid: [u8; 16]) -> Result<bool, DaemonError> {
        let guard = self
            .pivot_states
            .lock()
            .map_err(|_| DaemonError::Io("pivot_states lock poisoned".to_owned()))?;
        Ok(guard
            .get(&sid)
            .is_some_and(|st| st.mode == SessionPivotMode::PtyResume))
    }

    /// Records a cookie-verified `OSC 7501` status update for dual-channel pivot gating.
    pub fn handle_session_osc7501(
        &self,
        req: &SessionOsc7501UpdateReq,
    ) -> Result<SessionOsc7501UpdateResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let state = validate_status_state(&req.state, "osc7501")?;
        let recorded_ns = req.recorded_ns.unwrap_or_else(|| SystemClock.now_ns());

        let mut guard = self
            .pivot_states
            .lock()
            .map_err(|_| DaemonError::Io("pivot_states lock poisoned".to_owned()))?;
        if !guard.contains_key(&sid)
            && guard.len() >= MAX_TRACKED_PIVOT_SESSIONS
            && let Some(oldest_key) = guard
                .iter()
                .filter(|(_, v)| v.mode == SessionPivotMode::ChatUi)
                .min_by_key(|(_, v)| v.osc7501_state.as_ref().map_or(0, |(_, ts)| *ts))
                .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
        let entry = guard.entry(sid).or_default();
        if let Some((_, prev_ts)) = &entry.osc7501_state
            && recorded_ns < *prev_ts
        {
            return Ok(SessionOsc7501UpdateResp {
                session_id: req.session_id.clone(),
                state: entry
                    .osc7501_state
                    .as_ref()
                    .map_or_else(|| state.clone(), |(s, _)| s.clone()),
                recorded_ns: *prev_ts,
            });
        }
        entry.osc7501_state = Some((state.clone(), recorded_ns));
        Ok(SessionOsc7501UpdateResp {
            session_id: req.session_id.clone(),
            state,
            recorded_ns,
        })
    }

    /// Returns the fencing token and dual-channel idle status for a chat session.
    pub fn handle_session_pivot_status(
        &self,
        req: &ChatSessionIdReq,
    ) -> Result<SessionPivotStatusResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let persisted_turn_count = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            if db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {}",
                    req.session_id
                )));
            }
            db.list_session_nodes(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .len()
        };

        let hook_snap = self
            .hook_states
            .lock()
            .map_err(|_| DaemonError::Io("hook map poisoned".to_owned()))?
            .get(&sid)
            .cloned();
        let pivot_snap = self
            .pivot_states
            .lock()
            .map_err(|_| DaemonError::Io("pivot_states lock poisoned".to_owned()))?
            .get(&sid)
            .cloned()
            .unwrap_or_default();

        let now_ns = SystemClock.now_ns();
        let (effective_state, effective_source) = resolve_dual_channel_state(
            hook_snap.as_ref(),
            pivot_snap.osc7501_state.as_ref(),
            now_ns,
        );

        Ok(SessionPivotStatusResp {
            session_id: req.session_id.clone(),
            mode: pivot_snap.mode,
            provider_session_id: pivot_snap.provider_session_id,
            fence_token: pivot_snap.fence_token,
            pty_session_id: pivot_snap.pty_session_id,
            hook_state: hook_snap.as_ref().map(|h| h.state.clone()),
            hook_recorded_ns: hook_snap.as_ref().map(|h| h.recorded_ns),
            osc7501_state: pivot_snap.osc7501_state.as_ref().map(|(s, _)| s.clone()),
            osc7501_recorded_ns: pivot_snap.osc7501_state.as_ref().map(|(_, ts)| *ts),
            effective_state,
            effective_source,
            persisted_turn_count,
        })
    }

    /// Transitions a chat session between Chat-UI and interactive `srx-pty --resume`.
    pub fn handle_session_pivot(
        &self,
        req: &SessionPivotReq,
    ) -> Result<SessionPivotResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let provider_id = validate_provider_session_id(&req.provider_session_id)?;
        if self.cuj1_turn_in_flight(&req.session_id) {
            return Err(DaemonError::BadRequest(
                "cannot pivot while a chat turn is in flight".to_owned(),
            ));
        }

        // Verify session exists before inspecting/mutating pivot state.
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            if db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {}",
                    req.session_id
                )));
            }
        }

        let hook_snap = self
            .hook_states
            .lock()
            .map_err(|_| DaemonError::Io("hook map poisoned".to_owned()))?
            .get(&sid)
            .cloned();
        let current = self
            .pivot_states
            .lock()
            .map_err(|_| DaemonError::Io("pivot_states lock poisoned".to_owned()))?
            .get(&sid)
            .cloned()
            .unwrap_or_default();

        if req.expected_fence_token != current.fence_token {
            return Err(DaemonError::BadRequest(format!(
                "fence token mismatch: expected {}, actual {}",
                req.expected_fence_token, current.fence_token
            )));
        }
        if current.mode == req.target_mode {
            return Err(DaemonError::BadRequest(
                "session is already in the requested pivot mode".to_owned(),
            ));
        }

        let now_ns = SystemClock.now_ns();
        let (effective_state, effective_source) =
            resolve_dual_channel_state(hook_snap.as_ref(), current.osc7501_state.as_ref(), now_ns);
        if !is_idle_turn_boundary(&effective_state) {
            return Err(DaemonError::BadRequest(format!(
                "pivot refused: session not idle (source={} state={effective_state})",
                signal_label(effective_source)
            )));
        }

        let new_fence = current.fence_token.saturating_add(1);
        let matcher = LinearSecretMatcher::default();

        let (checkpoint_content, next_pty_session_id, audit_event) = match req.target_mode {
            SessionPivotMode::PtyResume => {
                let (program, args) = match req.pty_program.as_deref() {
                    Some(p) if !p.trim().is_empty() => (p.to_owned(), req.pty_args.clone()),
                    _ => (
                        resolve_default_srx_pty_program(),
                        vec!["--resume".to_owned(), provider_id.clone()],
                    ),
                };
                let default_cwd = self.config.workspace_root.display().to_string();
                let spawned = self.pty_mgr.spawn(
                    &SessionSpawnReq {
                        worktree_id: None,
                        cwd: Some(default_cwd.clone()),
                        program: Some(program),
                        args,
                        cols: req.cols,
                        rows: req.rows,
                    },
                    &default_cwd,
                )?;
                let raw_note = format!(
                    "[pivot:chat_ui->pty_resume fence={new_fence} source={} provider_session_id={provider_id} pty_session_id={}]",
                    signal_label(effective_source),
                    spawned.session_id
                );
                let (clean_note, _) = matcher.redact(&raw_note);
                (clean_note, Some(spawned.session_id), "session_pivot_to_pty")
            }
            SessionPivotMode::ChatUi => {
                let mut transcript_parts = Vec::new();
                if let Some(pty_id) = current.pty_session_id.as_deref() {
                    if let Ok(read_resp) = self.pty_mgr.read(&SessionReadReq {
                        session_id: pty_id.to_owned(),
                        after_seq: 0,
                        max_bytes: Some(MAX_PIVOT_TRANSCRIPT_BYTES),
                    }) && !read_resp.data_utf8.trim().is_empty()
                    {
                        transcript_parts.push(read_resp.data_utf8);
                    }
                    let _ = self.pty_mgr.kill(&SessionKillReq {
                        session_id: pty_id.to_owned(),
                    });
                }
                if let Some(extra) = req.pty_transcript.as_deref()
                    && !extra.trim().is_empty()
                {
                    transcript_parts.push(extra.to_owned());
                }
                let combined = transcript_parts.join("\n");
                let bounded = truncate_utf8_bytes(&combined, MAX_PIVOT_TRANSCRIPT_BYTES);
                let (redacted_transcript, _) = matcher.redact(bounded);
                let raw_note = if redacted_transcript.is_empty() {
                    format!(
                        "[pivot:pty_resume->chat_ui fence={new_fence} source={} provider_session_id={provider_id}]",
                        signal_label(effective_source)
                    )
                } else {
                    format!(
                        "[pivot:pty_resume->chat_ui fence={new_fence} source={} provider_session_id={provider_id}]\n{redacted_transcript}",
                        signal_label(effective_source)
                    )
                };
                (raw_note, None, "session_pivot_to_chat")
            }
        };

        let cas_hash = self.write_chat_cas(&StoredNodePayload {
            role: "system".to_owned(),
            content: checkpoint_content,
            model_id: None,
            reasoning: None,
        })?;
        let node_id = *uuid::Uuid::now_v7().as_bytes();
        let (pivot_node_turn_index, persisted_turn_count) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let existing = db
                .list_session_nodes(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let next_turn = existing
                .last()
                .map_or(0, |n| n.turn_index.saturating_add(1));
            let parent_nid = existing.last().map(|n| n.node_id);
            db.append_session_node(
                node_id, sid, parent_nid, next_turn, 3, false, cas_hash, now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            (next_turn, existing.len().saturating_add(1))
        };

        {
            let mut guard = self
                .pivot_states
                .lock()
                .map_err(|_| DaemonError::Io("pivot_states lock poisoned".to_owned()))?;
            let entry = guard.entry(sid).or_default();
            entry.mode = req.target_mode;
            entry.provider_session_id = Some(provider_id.clone());
            entry.fence_token = new_fence;
            entry.pty_session_id = next_pty_session_id.clone();
        }

        self.append_oc_audit(
            "srxd:pivot",
            audit_event,
            &serde_json::json!({
                "session_id": req.session_id,
                "mode": req.target_mode,
                "fence_token": new_fence,
                "authorized_by": effective_source,
                "provider_session_id": provider_id,
                "pty_session_id": next_pty_session_id,
                "turn_index": pivot_node_turn_index,
            })
            .to_string(),
        );

        Ok(SessionPivotResp {
            session_id: req.session_id.clone(),
            mode: req.target_mode,
            provider_session_id: provider_id,
            fence_token: new_fence,
            authorized_by: effective_source,
            pty_session_id: next_pty_session_id,
            persisted_turn_count,
            pivot_node_turn_index: i64::from(pivot_node_turn_index),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_channel_prefers_fresh_hook_then_falls_back_after_120s() {
        let now = 200 * 1_000_000_000;
        let fresh_hook = HookStatusUpdate {
            session_id: srx_proto::SessionId([1u8; 16]),
            state: "running".to_owned(),
            recorded_ns: now - (PIVOT_OSC7501_FALLBACK_NS - 1),
        };
        let osc_idle = ("idle".to_owned(), now);
        assert_eq!(
            resolve_dual_channel_state(Some(&fresh_hook), Some(&osc_idle), now),
            ("running".to_owned(), SessionPivotSignal::Hook)
        );

        let stale_hook = HookStatusUpdate {
            session_id: srx_proto::SessionId([1u8; 16]),
            state: "running".to_owned(),
            recorded_ns: now - PIVOT_OSC7501_FALLBACK_NS,
        };
        assert_eq!(
            resolve_dual_channel_state(Some(&stale_hook), Some(&osc_idle), now),
            ("idle".to_owned(), SessionPivotSignal::Osc7501Fallback)
        );
        assert_eq!(
            resolve_dual_channel_state(Some(&stale_hook), None, now),
            ("stale_hook".to_owned(), SessionPivotSignal::Osc7501Fallback)
        );
        assert_eq!(
            resolve_dual_channel_state(None, None, now),
            ("unknown".to_owned(), SessionPivotSignal::Hook)
        );
    }

    #[test]
    fn validates_provider_session_id_bounds_and_prefix() {
        assert!(validate_provider_session_id("prov-sess-42").is_ok());
        assert!(validate_provider_session_id("a_b:c.d-1").is_ok());
        assert!(validate_provider_session_id("").is_err());
        assert!(validate_provider_session_id("-flag").is_err());
        assert!(validate_provider_session_id("bad/path").is_err());
        let too_long = "a".repeat(MAX_PROVIDER_SESSION_ID_BYTES + 1);
        assert!(validate_provider_session_id(&too_long).is_err());
    }
}
