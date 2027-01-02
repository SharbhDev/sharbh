//! Worktree/run lifecycle, PTY session RPCs, terminal resize/scroll/selection,
//! and editor tab close methods for [`SharbhDesktopView`]
//! (`design/reliability.md` Phase 3 Slice 3).

use crate::daemon::{DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult};
use crate::gpui_app::{InputTarget, ReviewSubTab, SharbhDesktopView};
use crate::terminal::{
    DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, MAX_TERM_COLS, MAX_TERM_ROWS, MIN_TERM_COLS,
    MIN_TERM_ROWS, TerminalScreen, format_pty_paste,
};
use gpui::{AsyncApp, Bounds, Context, FocusHandle, Pixels, WeakEntity};
use srx_kit::{PacingTier, PartRegion, SurfaceError};
use srx_proto::{
    RunCreateReq, RunRecord, RunUpdateReq, SessionKillReq, SessionResizeReq, SessionSpawnReq,
    SessionWriteReq, WorktreeCardState, WorktreeCardUpdateReq, WorktreeCreateReq,
    WorktreeRemoveReq,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Duration;

impl SharbhDesktopView {
    /// Returns the next Orca Kanban card state in cycle order.
    #[must_use]
    pub const fn next_worktree_card_state(state: WorktreeCardState) -> WorktreeCardState {
        match state {
            WorktreeCardState::Todo => WorktreeCardState::InProgress,
            WorktreeCardState::InProgress => WorktreeCardState::InReview,
            WorktreeCardState::InReview => WorktreeCardState::Completed,
            WorktreeCardState::Completed => WorktreeCardState::Todo,
        }
    }

    pub(crate) fn apply_worktree_workspace_scope(&mut self, worktree_id: Option<&str>) {
        let target_root = match worktree_id {
            Some(wt_id) => self
                .shell
                .live_state()
                .worktrees
                .iter()
                .find(|w| w.id == wt_id)
                .map(|w| std::path::PathBuf::from(&w.path))
                .filter(|p| p.is_dir())
                .or_else(|| self.workspace.root.clone()),
            None => self.primary_workspace_root.clone(),
        };
        if target_root != self.workspace.root {
            self.workspace.root = target_root;
            self.workspace.workspace_search_matches.clear();
            self.workspace.active_preview = None;
            let _ = self.workspace.rescan();
        }
        match worktree_id {
            Some(wt_id) => {
                let sessions = &self.shell.live_state().sessions;
                let keep_current = self.selected_session.as_deref().is_some_and(|sid| {
                    sessions
                        .iter()
                        .any(|s| s.session_id == sid && s.worktree_id.as_deref() == Some(wt_id))
                });
                if !keep_current {
                    let next_sid = sessions
                        .iter()
                        .find(|s| s.alive && s.worktree_id.as_deref() == Some(wt_id))
                        .or_else(|| {
                            sessions
                                .iter()
                                .find(|s| s.worktree_id.as_deref() == Some(wt_id))
                        })
                        .map(|s| s.session_id.clone());
                    self.selected_session = next_sid.clone();
                    if let Some(sid) = next_sid {
                        self.ensure_terminal_emulator(&sid);
                    }
                }
                let keep_chat = self.oc.active_session_id.as_deref().is_some_and(|sid| {
                    self.oc
                        .sessions
                        .iter()
                        .any(|s| s.session_id == sid && s.worktree_id.as_deref() == Some(wt_id))
                });
                if !keep_chat
                    && let Some(chat_sid) = self
                        .oc
                        .sessions
                        .iter()
                        .find(|s| !s.archived && s.worktree_id.as_deref() == Some(wt_id))
                        .map(|s| s.session_id.clone())
                {
                    if self.shell.daemon_state_dir().is_some() {
                        self.oc_switch_session(chat_sid);
                    } else {
                        self.oc.active_session_id = Some(chat_sid);
                    }
                }
            }
            None => {
                if self.selected_session.is_none() {
                    let sessions = &self.shell.live_state().sessions;
                    self.selected_session = sessions
                        .iter()
                        .find(|s| s.alive && s.worktree_id.is_none())
                        .or_else(|| sessions.iter().find(|s| s.alive))
                        .or_else(|| sessions.first())
                        .map(|s| s.session_id.clone());
                }
                if let Some(sid) = self.selected_session.clone() {
                    self.ensure_terminal_emulator(&sid);
                }
            }
        }
    }

    /// Switches the active worktree selection, workspace root, scoped terminal, and chat session.
    pub fn select_worktree(&mut self, worktree_id: String) {
        self.prefer_main_repo = false;
        self.selected_worktree = Some(worktree_id.clone());
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.apply_worktree_workspace_scope(Some(&worktree_id));
        self.status_message = format!("Selected worktree {worktree_id}.");
        if self.inspector_open
            && self.active_drawer_tool == srx_kit::ToolId::Review
            && self.review_sub_tab == ReviewSubTab::Diff
            && self.shell.daemon_state_dir().is_some()
        {
            let _ = self.load_selected_worktree_diff();
        }
    }

    /// Clears the active worktree selection and restores the primary repository workspace.
    pub fn clear_selected_worktree(&mut self) {
        self.prefer_main_repo = true;
        self.selected_worktree = None;
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.apply_worktree_workspace_scope(None);
        self.status_message = "Switched to primary repository workspace.".to_owned();
    }

    /// Selects `worktree_id`, spawns a worktree-scoped terminal, and focuses it (blocked in TV kiosk).
    pub fn spawn_worktree_terminal(&mut self, worktree_id: String) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.select_worktree(worktree_id);
        self.spawn_shell_session()?;
        self.terminal_drawer_open = true;
        self.terminal_maximized = false;
        self.workspace.splits.bottom_dock.open = true;
        self.active_stage_overlay = None;
        if self.selected_session.is_some() {
            self.active_input = InputTarget::TerminalLive;
        }
        self.persist_workbench_layout();
        Ok(())
    }

    /// Updates a worktree Kanban card state via `srxd` (blocked in TV kiosk mode).
    pub fn update_worktree_card_state(
        &mut self,
        worktree_id: String,
        card_state: WorktreeCardState,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let trimmed_id = worktree_id.trim();
        if trimmed_id.is_empty() {
            return Err(SurfaceError::Platform(
                "worktree id cannot be empty".to_owned(),
            ));
        }
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::UpdateWorktreeCard(
                WorktreeCardUpdateReq {
                    id: trimmed_id.to_owned(),
                    card_state,
                },
            ))?;
        self.refresh_daemon_with_status(format!(
            "Worktree {trimmed_id} moved to {}.",
            card_state.as_str()
        ));
        Ok(())
    }

    /// Removes the selected worktree via `srxd` (blocked in TV kiosk mode).
    pub fn remove_selected_worktree(&mut self, force: bool) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(id) = self.selected_worktree.clone() else {
            self.status_message = "Select a worktree first.".to_owned();
            return Ok(());
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::RemoveWorktree(WorktreeRemoveReq {
                id: id.clone(),
                force,
            }))?;
        self.selected_worktree = None;
        self.apply_worktree_workspace_scope(None);
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.apply_worktree_workspace_scope(None);
        self.refresh_daemon_with_status(format!("Removed worktree {id}."));
        Ok(())
    }

    /// Selects an active or stopped orchestration run in the sidebar.
    pub fn select_run(&mut self, run_id: String) {
        self.selected_run = Some(run_id.clone());
        self.status_message = format!("Selected run {run_id}.");
    }

    /// Starts a new orchestration run via `srxd` (blocked in TV kiosk mode).
    pub fn start_run(&mut self, name: Option<String>) -> Result<RunRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let run_name = match name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(SurfaceError::Platform(
                        "run name cannot be empty".to_owned(),
                    ));
                }
                trimmed.to_owned()
            }
            None => format!("run-{}", self.run_counter),
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateRun(RunCreateReq {
                name: run_name,
                worktree_id: self.selected_worktree.clone(),
                max_depth: Some(4),
            }))?;
        self.run_counter = self.run_counter.saturating_add(1);
        let DesktopLiveResult::Run(record) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for CreateRun".to_owned(),
            ));
        };
        self.selected_run = Some(record.id.clone());
        self.refresh_daemon_with_status(format!("Started run {}.", record.name));
        Ok(record)
    }

    /// Updates one orchestration run status via `srxd` (blocked in TV kiosk mode).
    pub fn update_run_status(
        &mut self,
        run_id: String,
        status: &str,
    ) -> Result<RunRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let trimmed_id = run_id.trim();
        if trimmed_id.is_empty() {
            return Err(SurfaceError::Platform("run id cannot be empty".to_owned()));
        }
        let normalized = match status.trim().to_ascii_lowercase().as_str() {
            "active" => "active",
            "stopped" => "stopped",
            "completed" => "completed",
            other => {
                return Err(SurfaceError::Platform(format!(
                    "invalid run status '{other}'; expected active, stopped, or completed"
                )));
            }
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::UpdateRun(RunUpdateReq {
                run_id: trimmed_id.to_owned(),
                status: normalized.to_owned(),
            }))?;
        let DesktopLiveResult::Run(record) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for UpdateRun".to_owned(),
            ));
        };
        let verb = match normalized {
            "active" => "Resumed",
            "completed" => "Completed",
            _ => "Stopped",
        };
        self.refresh_daemon_with_status(format!("{verb} run {}.", record.name));
        Ok(record)
    }

    /// Stops one orchestration run via `srxd` (blocked in TV kiosk mode).
    pub fn stop_run(&mut self, run_id: String) -> Result<RunRecord, SurfaceError> {
        self.update_run_status(run_id, "stopped")
    }

    /// Resumes one stopped orchestration run via `srxd` (blocked in TV kiosk mode).
    pub fn resume_run(&mut self, run_id: String) -> Result<RunRecord, SurfaceError> {
        self.update_run_status(run_id, "active")
    }

    /// Marks one orchestration run completed via `srxd` (blocked in TV kiosk mode).
    pub fn complete_run(&mut self, run_id: String) -> Result<RunRecord, SurfaceError> {
        self.update_run_status(run_id, "completed")
    }

    /// Stops the currently selected orchestration run (blocked in TV kiosk mode).
    pub fn stop_selected_run(&mut self) -> Result<Option<RunRecord>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(run_id) = self.selected_run.clone() else {
            self.status_message = "Select a run first.".to_owned();
            return Ok(None);
        };
        Ok(Some(self.stop_run(run_id)?))
    }

    /// Creates a quick worktree via `srxd` (blocked in TV kiosk mode).
    pub fn create_quick_worktree(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let slug = format!("wt-{}", self.worktree_counter);
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateWorktree(WorktreeCreateReq {
                slug: slug.clone(),
                branch: Some(format!("task/{slug}")),
                base_ref: None,
                cow_seed: false,
            }))?;
        self.worktree_counter = self.worktree_counter.saturating_add(1);
        if let DesktopLiveResult::Worktree(record) = result {
            let wt_id = record.id.clone();
            self.selected_worktree = Some(wt_id.clone());
            self.refresh_daemon_with_status(format!("Created worktree {}.", record.slug));
            self.apply_worktree_workspace_scope(Some(&wt_id));
            let _ = self.spawn_shell_session();
            self.terminal_drawer_open = true;
            self.terminal_maximized = false;
            self.workspace.splits.bottom_dock.open = true;
            self.persist_workbench_layout();
        } else {
            self.refresh_daemon();
        }
        Ok(())
    }

    /// Creates a quick CoW-seeded worktree via `srxd` (blocked in TV kiosk mode).
    pub fn create_quick_worktree_cow(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let slug = format!("wt-{}", self.worktree_counter);
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateWorktree(WorktreeCreateReq {
                slug: slug.clone(),
                branch: Some(format!("task/{slug}")),
                base_ref: None,
                cow_seed: true,
            }))?;
        self.worktree_counter = self.worktree_counter.saturating_add(1);
        if let DesktopLiveResult::Worktree(record) = result {
            let wt_id = record.id.clone();
            self.selected_worktree = Some(wt_id.clone());
            self.refresh_daemon_with_status(format!("Created CoW worktree {}.", record.slug));
            self.apply_worktree_workspace_scope(Some(&wt_id));
            let _ = self.spawn_shell_session();
            self.terminal_drawer_open = true;
            self.terminal_maximized = false;
            self.workspace.splits.bottom_dock.open = true;
            self.persist_workbench_layout();
        } else {
            self.refresh_daemon();
        }
        Ok(())
    }

    /// Ensures a live [`TerminalScreen`] emulator exists for `session_id`.
    pub(crate) fn ensure_terminal_emulator(&mut self, session_id: &str) {
        self.terminal_emulators
            .entry(session_id.to_owned())
            .or_insert_with(|| TerminalScreen::new(DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS));
    }

    pub(crate) fn queue_session_read_v2(&mut self, session_id: &str) {
        if self.daemon_worker.is_some() {
            let (after_seq, expected_generation) = self.session_read_v2_params(session_id);
            let _ = self.submit_daemon_action(
                DesktopLiveAction::ReadSessionV2(srx_proto::SessionReadV2Req {
                    session_id: session_id.to_owned(),
                    after_seq,
                    expected_generation,
                    max_bytes: Some(16_384),
                }),
                Some(session_id.to_owned()),
                false,
            );
        } else {
            let _ = self.poll_selected_session_incremental();
        }
    }

    /// Spawns a shell PTY session via `srxd` (blocked in TV kiosk mode).
    pub fn spawn_shell_session(&mut self) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::SpawnSession(SessionSpawnReq {
                worktree_id: self.selected_worktree.clone(),
                cwd: None,
                program: None,
                args: Vec::new(),
                cols: Some(DEFAULT_TERM_COLS as u16),
                rows: Some(DEFAULT_TERM_ROWS as u16),
            }))?;
        if let DesktopLiveResult::Session(info) = result {
            let sid = info.session_id;
            self.selected_session = Some(sid.clone());
            self.ensure_terminal_emulator(&sid);
            self.queue_session_read_v2(&sid);
            self.refresh_daemon_with_status(format!("Spawned session {sid}."));
        } else {
            self.refresh_daemon();
        }
        Ok(())
    }

    pub(crate) fn session_read_v2_params(&self, session_id: &str) -> (u64, Option<u64>) {
        if let Some(tracker) = self.session_cursor_trackers.get(session_id)
            && (tracker.expected_generation().is_some() || tracker.after_seq() > 0)
        {
            return (tracker.after_seq(), tracker.expected_generation());
        }
        (
            self.session_cursors.get(session_id).copied().unwrap_or(0),
            None,
        )
    }

    pub(crate) fn apply_session_read_v2_result(
        &mut self,
        session_id: String,
        resp: srx_proto::SessionReadV2Resp,
    ) -> bool {
        let tracker = self
            .session_cursor_trackers
            .entry(session_id.clone())
            .or_default();
        let update = tracker.apply(&resp);
        let prev_seq = *self.session_cursors.get(&session_id).unwrap_or(&0);
        self.session_cursors
            .insert(session_id.clone(), resp.next_seq);
        let is_reset = matches!(update, srx_kit::CursorUpdate::Reset(_));
        if is_reset && let Some(term) = self.terminal_emulators.get_mut(&session_id) {
            term.clear();
        }
        let should_feed = !resp.data_utf8.is_empty() && (is_reset || resp.next_seq > prev_seq);
        if should_feed {
            self.terminal_emulators
                .entry(session_id.clone())
                .or_insert_with(|| TerminalScreen::new(DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS))
                .feed(&resp.data_utf8);
            self.stream_poll_count = self.stream_poll_count.saturating_add(1);
        }
        self.shell.subsystems_mut().tasks.update_run_status(
            &session_id,
            resp.alive,
            resp.exit_code,
        );
        self.shell.subsystems_mut().tests.ingest_stream_chunk(
            &session_id,
            &resp.data_utf8,
            resp.alive,
            resp.exit_code,
        );
        if self
            .zed_repl
            .ingest_stream_chunk(&session_id, &resp.data_utf8, resp.alive)
        {
            self.mark_region_dirty(PartRegion::DiffDrawer);
        }
        let state = if resp.alive { "alive" } else { "exited" };
        if let srx_kit::CursorUpdate::Reset(reason) = update {
            self.status_message = format!(
                "Session {session_id}: gen={} seq={} ({state}) [resync={reason:?}].",
                resp.generation, resp.next_seq
            );
        } else if resp.next_seq != prev_seq || !resp.alive {
            self.status_message = format!("Session {session_id}: seq={} ({state}).", resp.next_seq);
        }
        matches!(
            update,
            srx_kit::CursorUpdate::Reset(_) | srx_kit::CursorUpdate::StateChange
        ) || !resp.data_utf8.is_empty()
            || resp.next_seq != prev_seq
            || !resp.alive
    }

    /// Reads incremental output from the selected PTY session starting at its saved cursor.
    pub fn poll_selected_session_incremental(&mut self) -> Result<bool, SurfaceError> {
        let Some(session_id) = self.selected_session.clone() else {
            return Ok(false);
        };
        let (after_seq, expected_generation) = self.session_read_v2_params(&session_id);
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ReadSessionV2(
                srx_proto::SessionReadV2Req {
                    session_id: session_id.clone(),
                    after_seq,
                    expected_generation,
                    max_bytes: Some(16_384),
                },
            ))?;
        let DesktopLiveResult::SessionOutputV2(resp) = result else {
            return Ok(false);
        };
        Ok(self.apply_session_read_v2_result(session_id, resp))
    }

    /// Reads incremental output from the selected PTY session.
    pub fn read_selected_session(&mut self) -> Result<(), SurfaceError> {
        if self.selected_session.is_none() {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        }
        let changed = self.poll_selected_session_incremental()?;
        if !changed && let Some(sid) = &self.selected_session {
            let seq = *self.session_cursors.get(sid).unwrap_or(&0);
            self.status_message = format!("No new output past seq {seq}.");
        }
        Ok(())
    }

    /// Sends UTF-8 input to the selected PTY session (blocked in TV kiosk mode).
    pub fn send_session_input(&mut self, data_utf8: String) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(session_id) = self.selected_session.clone() else {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        };
        if self.daemon_worker.is_some() {
            let _ = self.submit_daemon_action(
                DesktopLiveAction::WriteSession(SessionWriteReq {
                    session_id: session_id.clone(),
                    data_utf8,
                }),
                Some(session_id.clone()),
                false,
            )?;
            self.queue_session_read_v2(&session_id);
        } else {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::WriteSession(SessionWriteReq {
                    session_id,
                    data_utf8,
                }))?;
            let _ = self.poll_selected_session_incremental();
        }
        self.mark_region_dirty(PartRegion::TerminalDock);
        Ok(())
    }

    /// Terminates the selected PTY session (blocked in TV kiosk mode).
    pub fn kill_selected_session(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(session_id) = self.selected_session.clone() else {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::KillSession(SessionKillReq {
                session_id: session_id.clone(),
            }))?;
        self.terminal_emulators.remove(&session_id);
        self.session_cursors.remove(&session_id);
        self.session_cursor_trackers.remove(&session_id);
        self.last_term_dims.remove(&session_id);
        if self.selected_session.as_deref() == Some(session_id.as_str()) {
            self.term_selection = None;
            let next_alive = self
                .shell
                .live_state()
                .sessions
                .iter()
                .find(|s| s.session_id != session_id && s.alive)
                .or_else(|| {
                    self.shell
                        .live_state()
                        .sessions
                        .iter()
                        .find(|s| s.session_id != session_id)
                })
                .map(|s| s.session_id.clone());
            self.selected_session = next_alive;
            if self.selected_session.is_none() {
                self.terminal_drawer_open = false;
                self.terminal_maximized = false;
                self.workspace.splits.bottom_dock.open = false;
                self.active_input = InputTarget::ChatComposer;
                self.persist_workbench_layout();
            }
        }
        self.refresh_daemon_with_status(format!("Killed session {session_id}."));
        Ok(())
    }

    /// Returns a plain-text snapshot of the active PTY session directly from [`TerminalScreen`].
    #[must_use]
    pub fn active_session_text(&self) -> String {
        self.selected_session
            .as_deref()
            .and_then(|sid| self.terminal_emulators.get(sid))
            .map(TerminalScreen::plain_text_snapshot)
            .unwrap_or_default()
    }

    /// Evicts emulator, cursor, and dimension state for sessions absent from `live_ids`.
    pub fn evict_removed_sessions(&mut self, live_ids: &BTreeSet<String>) {
        if self
            .selected_session
            .as_ref()
            .is_some_and(|id| !live_ids.contains(id))
        {
            self.selected_session = None;
            self.term_selection = None;
        }
        self.terminal_emulators
            .retain(|id, _| live_ids.contains(id));
        self.session_cursors.retain(|id, _| live_ids.contains(id));
        self.session_cursor_trackers
            .retain(|id, _| live_ids.contains(id));
        self.last_term_dims.retain(|id, _| live_ids.contains(id));
    }

    /// Clears the visible scrollback buffer without rewinding the incremental sequence cursor.
    pub fn clear_selected_session_output(&mut self) {
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            term.clear();
        }
        self.status_message = "Cleared terminal output.".to_owned();
    }

    /// Toggles automatic background PTY streaming on or off.
    pub fn toggle_streaming(&mut self) -> bool {
        self.streaming_enabled = !self.streaming_enabled;
        self.status_message = if self.streaming_enabled {
            "Streaming enabled.".to_owned()
        } else {
            "Streaming paused.".to_owned()
        };
        self.streaming_enabled
    }

    /// Returns the active polling interval in milliseconds derived from [`AdaptiveFramePacer`].
    pub fn stream_interval_ms(&self) -> Option<u64> {
        match self.active_pacing_tier() {
            PacingTier::Dormant0Hz => None,
            PacingTier::TvWallboard2Hz => Some(crate::gpui::kiosk::TV_KIOSK_POLL_MS),
            PacingTier::InteractiveNative { .. } => Some(50),
            PacingTier::BackgroundStream15Hz => Some(500),
        }
    }

    /// Keeps the initial desktop window minimal-by-default (`Chat`, collapsed drawers, `F2 Flat`).
    pub fn bootstrap_interactive_window(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        self.terminal_drawer_open = false;
        self.terminal_maximized = false;
        self.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
        self.workspace.splits.bottom_dock.open = false;
        self.sidebar_collapsed = true;
        self.inspector_open = false;
        self.active_stage_overlay = None;
        self.active_input = InputTarget::ChatComposer;
        self.status_message = "Ready. Use / for commands or @ for context.".to_owned();
    }

    /// Selects a session and focuses the live terminal pane (read-only on TV kiosks).
    pub fn select_session_and_focus(&mut self, sid: String) {
        self.ensure_terminal_emulator(&sid);
        self.selected_session = Some(sid.clone());
        self.term_selection = None;
        self.queue_session_read_v2(&sid);
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::TerminalLive;
        }
    }

    /// Spawns a new interactive shell session, reveals the terminal split, and focuses it.
    pub fn new_terminal_and_focus(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks terminal spawn.".to_owned();
            return;
        }
        if !self.terminal_drawer_open {
            self.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
            self.terminal_maximized = false;
        }
        self.terminal_drawer_open = true;
        self.workspace.splits.bottom_dock.open = true;
        let res = self.spawn_shell_session();
        self.apply_action_status(res);
        if self.selected_session.is_some() {
            self.active_input = InputTarget::TerminalLive;
        }
    }

    /// Closes one open editor tab, records it in `closed_tabs`, and selects an adjacent tab.
    pub fn close_editor_tab(&mut self, rel_path: &str) {
        if let Some(pane) = self.workspace.splits.focused_pane_mut()
            && let Some(tab_id) = pane
                .tabs
                .iter()
                .find(|t| t.rel_path == rel_path)
                .map(|t| t.id)
        {
            let _ = pane.close_tab(tab_id);
        }
        if let Some(pos) = self.open_tabs.iter().position(|p| p == rel_path) {
            let closed = self.open_tabs.remove(pos);
            self.closed_tabs.retain(|p| p != &closed);
            if self.closed_tabs.len() >= 32 {
                self.closed_tabs.remove(0);
            }
            self.closed_tabs.push(closed);
            let was_active = self
                .workspace
                .active_doc
                .as_ref()
                .is_some_and(|d| d.rel_path == rel_path)
                || self
                    .workspace
                    .active_preview
                    .as_ref()
                    .is_some_and(|p| p.rel_path == rel_path);
            if was_active {
                if let Some(next) = self
                    .open_tabs
                    .get(pos.min(self.open_tabs.len().saturating_sub(1)))
                    .cloned()
                {
                    let _ = self.open_workspace_file(&next);
                } else {
                    self.workspace.active_doc = None;
                    self.workspace.active_preview = None;
                    self.media_pdf_page = 0;
                }
            }
        }
    }

    /// Reopens the most recently closed editor tab (`Primary+Shift+T`).
    pub fn reopen_closed_tab(&mut self) -> Result<Option<String>, SurfaceError> {
        let Some(rel_path) = self.closed_tabs.pop() else {
            self.status_message = "No closed tabs to reopen.".to_owned();
            return Ok(None);
        };
        if let Err(err) = self.open_workspace_file(&rel_path) {
            self.status_message = format!("Could not reopen {rel_path}: {err}");
            return Err(err);
        }
        self.status_message = format!("Reopened tab {rel_path}.");
        Ok(Some(rel_path))
    }

    /// Closes every open editor tab except `keep_rel` (read-only TV kiosk returns `TvKioskReadOnly`).
    pub fn close_other_tabs_for(&mut self, keep_rel: &str) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let to_close: Vec<String> = self
            .open_tabs
            .iter()
            .filter(|p| p.as_str() != keep_rel)
            .cloned()
            .collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} other tab(s).");
        Ok(count)
    }

    /// Closes every open editor or preview tab except the currently active file.
    pub fn close_other_tabs(&mut self) -> usize {
        let Some(active) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
            .or_else(|| {
                self.workspace
                    .active_preview
                    .as_ref()
                    .map(|p| p.rel_path.clone())
            })
        else {
            return 0;
        };
        let to_close: Vec<String> = self
            .open_tabs
            .iter()
            .filter(|p| p.as_str() != active)
            .cloned()
            .collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} other tab(s).");
        count
    }

    /// Closes every open editor tab and records each closed path in `closed_tabs` (cap 32).
    pub fn close_all_tabs(&mut self) -> usize {
        if let Some(pane) = self.workspace.splits.focused_pane_mut() {
            pane.tabs.clear();
            pane.active_tab = 0;
            pane.mru_history.clear();
        }
        let to_close: Vec<String> = std::mem::take(&mut self.open_tabs);
        let count = to_close.len();
        for rel in to_close {
            self.closed_tabs.retain(|p| p != &rel);
            if self.closed_tabs.len() >= 32 {
                self.closed_tabs.remove(0);
            }
            self.closed_tabs.push(rel.clone());
            self.workspace.open_docs.remove(&rel);
        }
        self.workspace.active_doc = None;
        self.workspace.active_preview = None;
        self.media_pdf_page = 0;
        self.status_message = format!("Closed {count} tab(s).");
        count
    }

    /// Focuses `pane_id` and syncs `active_doc` to that pane's active tab (read-only safe).
    pub fn focus_split_pane(&mut self, pane_id: u64) -> Result<(), SurfaceError> {
        self.workspace.sync_active_doc_into_map();
        if !self.workspace.splits.focus_pane(pane_id) {
            return Err(SurfaceError::Platform(format!(
                "split pane #{pane_id} not found"
            )));
        }
        let tab_path = self
            .workspace
            .splits
            .focused_pane()
            .and_then(|p| p.active())
            .map(|t| t.rel_path.clone());
        if let Some(path) = tab_path
            && !path.is_empty()
        {
            if self
                .workspace
                .active_doc
                .as_ref()
                .is_none_or(|d| d.rel_path != path)
            {
                self.open_workspace_file(&path)?;
            }
        } else {
            self.workspace.active_doc = None;
            self.workspace.active_preview = None;
            self.media_pdf_page = 0;
        }
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.status_message = format!("Focused pane #{pane_id}.");
        Ok(())
    }

    /// Focuses `pane_id` and opens or selects `rel_path` inside that pane.
    pub fn open_tab_in_split_pane(
        &mut self,
        pane_id: u64,
        rel_path: &str,
    ) -> Result<(), SurfaceError> {
        self.workspace.sync_active_doc_into_map();
        if !self.workspace.splits.focus_pane(pane_id) {
            return Err(SurfaceError::Platform(format!(
                "split pane #{pane_id} not found"
            )));
        }
        self.open_workspace_file(rel_path)
    }

    /// Focuses `pane_id` and places the caret on `line_idx` outside TV kiosk mode.
    pub fn focus_split_pane_at_line(
        &mut self,
        pane_id: u64,
        line_idx: usize,
    ) -> Result<(), SurfaceError> {
        self.focus_split_pane(pane_id)?;
        if !self.shell.is_kiosk_tv() && self.workspace.active_doc.is_some() {
            self.click_editor_canvas(line_idx, 0, 1, false, false)?;
        }
        Ok(())
    }

    /// Splits the focused editor pane along `axis` and mirrors the split to `shell.ide().grid`.
    pub fn split_editor_pane(&mut self, axis: srx_kit::PaneSplitAxis) -> Result<u64, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.workspace.sync_active_doc_into_map();
        let Some(new_id) = self.workspace.splits.split_pane(axis) else {
            return Err(SurfaceError::PlanCapExceeded {
                detail: "editor split limit reached".to_owned(),
            });
        };
        let ide_axis = match axis {
            srx_kit::PaneSplitAxis::Horizontal => srx_kit::SplitAxis::Horizontal,
            srx_kit::PaneSplitAxis::Vertical => srx_kit::SplitAxis::Vertical,
        };
        let _ = self
            .shell
            .dispatch_ide_action(crate::ide::IdeAction::SplitGroup { axis: ide_axis });
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        let dir = if axis == srx_kit::PaneSplitAxis::Horizontal {
            "right"
        } else {
            "down"
        };
        self.status_message = format!(
            "Split {dir} ({} panes).",
            self.workspace.splits.root.pane_count()
        );
        Ok(new_id)
    }

    /// Closes `pane_id` when multiple panes exist and syncs `active_doc` to the focused pane.
    pub fn close_split_pane(&mut self, pane_id: u64) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.workspace.sync_active_doc_into_map();
        if !self.workspace.splits.close_pane(pane_id) {
            self.status_message = "Cannot close the last editor pane.".to_owned();
            return Ok(false);
        }
        let next_path = self
            .workspace
            .splits
            .focused_pane()
            .and_then(|p| p.active())
            .map(|t| t.rel_path.clone());
        if let Some(path) = next_path
            && !path.is_empty()
        {
            let _ = self.open_workspace_file(&path);
        } else {
            self.workspace.active_doc = None;
            self.workspace.active_preview = None;
            self.media_pdf_page = 0;
        }
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.status_message = format!(
            "Closed pane ({} panes).",
            self.workspace.splits.root.pane_count()
        );
        Ok(true)
    }

    /// Closes `rel_path` in `pane_id` and collapses empty split panes when multiple panes exist.
    pub fn close_tab_in_split_pane(
        &mut self,
        pane_id: u64,
        rel_path: &str,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let mut removed = false;
        let mut pane_empty = false;
        let mut next_tab_in_pane = None;
        if let Some(pane) = self.workspace.splits.root.find_pane_mut(pane_id) {
            if let Some(tab_id) = pane
                .tabs
                .iter()
                .find(|t| t.rel_path == rel_path)
                .map(|t| t.id)
            {
                removed = pane.close_tab(tab_id).is_some();
            }
            pane_empty = pane.tabs.is_empty();
            next_tab_in_pane = pane.active().map(|t| t.rel_path.clone());
        }
        if removed {
            self.closed_tabs.retain(|p| p != rel_path);
            if self.closed_tabs.len() >= 32 {
                self.closed_tabs.remove(0);
            }
            self.closed_tabs.push(rel_path.to_owned());
        }
        if !split_tree_contains_tab(&self.workspace.splits.root, rel_path) {
            self.open_tabs.retain(|p| p != rel_path);
        }
        let pane_count = self.workspace.splits.root.pane_count();
        if pane_id == self.workspace.splits.focused_pane_id {
            if let Some(next_rel) = next_tab_in_pane {
                let _ = self.open_workspace_file(&next_rel);
            } else if pane_count > 1 {
                let _ = self.close_split_pane(pane_id)?;
            } else {
                self.workspace.active_doc = None;
                self.workspace.active_preview = None;
                self.media_pdf_page = 0;
            }
        } else if pane_empty && pane_count > 1 {
            let _ = self.workspace.splits.close_pane(pane_id);
        }
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        Ok(())
    }

    /// Switches to the 0-based tab slot (`Primary+1`..`Primary+9`; slot 8 targets the last tab).
    pub fn select_tab_by_index(&mut self, index: usize) -> Result<Option<String>, SurfaceError> {
        if self.open_tabs.is_empty() {
            return Ok(None);
        }
        let target_idx = if index == 8 && self.open_tabs.len() < 9 {
            self.open_tabs.len() - 1
        } else {
            index
        };
        let Some(rel) = self.open_tabs.get(target_idx).cloned() else {
            return Ok(None);
        };
        self.open_workspace_file(&rel)?;
        self.status_message = format!("Switched to tab {}: {rel}.", target_idx + 1);
        Ok(Some(rel))
    }

    /// Closes every tab strictly to the right of the active tab in `open_tabs`.
    pub fn close_tabs_to_right(&mut self) -> usize {
        let Some(active) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return 0;
        };
        let Some(pos) = self.open_tabs.iter().position(|p| p == &active) else {
            return 0;
        };
        let to_close: Vec<String> = self.open_tabs.iter().skip(pos + 1).cloned().collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} tab(s) to the right.");
        count
    }

    /// Closes every open tab strictly to the right of `anchor_rel` (refused in TV kiosk mode).
    pub fn close_tabs_to_right_for(&mut self, anchor_rel: &str) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self.open_tabs.iter().position(|p| p == anchor_rel) else {
            return Ok(0);
        };
        let to_close: Vec<String> = self.open_tabs.iter().skip(pos + 1).cloned().collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} tab(s) to the right.");
        Ok(count)
    }

    /// Closes every open tab strictly to the left of the active tab.
    pub fn close_tabs_to_left(&mut self) -> usize {
        let Some(active) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return 0;
        };
        let Some(pos) = self.open_tabs.iter().position(|p| p == &active) else {
            return 0;
        };
        let to_close: Vec<String> = self.open_tabs.iter().take(pos).cloned().collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} tab(s) to the left.");
        count
    }

    /// Closes every unmodified (clean) open tab while keeping dirty tabs open.
    pub fn close_unmodified_tabs(&mut self) -> usize {
        let active_dirty = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.as_str(), d.dirty));
        let to_close: Vec<String> = self
            .open_tabs
            .iter()
            .filter(|rel| {
                if let Some((active_rel, dirty)) = active_dirty
                    && active_rel == rel.as_str()
                {
                    return !dirty;
                }
                self.workspace
                    .open_docs
                    .get(rel.as_str())
                    .is_some_and(|d| !d.dirty)
            })
            .cloned()
            .collect();
        let count = to_close.len();
        for rel in to_close {
            self.close_editor_tab(&rel);
        }
        self.status_message = format!("Closed {count} unmodified tab(s).");
        count
    }

    /// Moves the active tab left (`delta < 0`) or right (`delta > 0`) in `open_tabs`.
    pub fn move_active_tab(&mut self, delta: isize) -> bool {
        if self.open_tabs.len() <= 1 || delta == 0 {
            return false;
        }
        let Some(active) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return false;
        };
        let Some(idx) = self.open_tabs.iter().position(|p| p == &active) else {
            return false;
        };
        let len = self.open_tabs.len();
        let target = if delta < 0 {
            idx.saturating_sub(delta.unsigned_abs())
        } else {
            idx.saturating_add(delta.unsigned_abs()).min(len - 1)
        };
        if target == idx {
            return false;
        }
        let item = self.open_tabs.remove(idx);
        self.open_tabs.insert(target, item);
        self.status_message = format!("Moved tab {active} to slot {}.", target + 1);
        true
    }

    /// Returns `true` when the active terminal needs a `SIGWINCH` resize RPC.
    pub fn last_term_bounds_resize_needed(&self, cols: u16, rows: u16) -> bool {
        let Some(sid) = &self.selected_session else {
            return false;
        };
        self.last_term_dims.get(sid).copied() != Some((cols, rows))
    }

    /// Resizes the selected PTY session in both `TerminalScreen` and `srxd` (blocked in TV kiosk).
    pub fn resize_selected_session(&mut self, cols: u16, rows: u16) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let c = cols.clamp(MIN_TERM_COLS as u16, MAX_TERM_COLS as u16);
        let r = rows.clamp(MIN_TERM_ROWS as u16, MAX_TERM_ROWS as u16);
        let Some(sid) = self.selected_session.clone() else {
            return Ok(());
        };
        if self.last_term_dims.get(&sid).copied() == Some((c, r)) {
            return Ok(());
        }
        self.last_term_dims.insert(sid.clone(), (c, r));
        self.terminal_emulators
            .entry(sid.clone())
            .or_insert_with(|| TerminalScreen::new(usize::from(c), usize::from(r)))
            .resize(usize::from(c), usize::from(r));
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::ResizeSession(SessionResizeReq {
                    session_id: sid,
                    cols: c,
                    rows: r,
                }))?;
        }
        Ok(())
    }

    pub(crate) fn term_render_cache_handle(
        &self,
    ) -> Rc<RefCell<crate::gpui::pty::TerminalRenderCache>> {
        Rc::clone(&self.term_render_cache)
    }

    pub(crate) fn code_decoration_cache_handle(
        &self,
    ) -> Rc<RefCell<crate::gpui::code::LineDecorationCache>> {
        Rc::clone(&self.code_decoration_cache)
    }

    pub(crate) fn term_bounds_cell(&self) -> Rc<Cell<Option<Bounds<Pixels>>>> {
        Rc::clone(&self.last_term_bounds_cell)
    }

    pub(crate) fn term_metrics_cell(&self) -> Rc<Cell<(f32, f32)>> {
        Rc::clone(&self.last_term_metrics_cell)
    }

    pub(crate) fn recorded_term_dims(&self, sid: &str) -> Option<(u16, u16)> {
        self.last_term_dims.get(sid).copied()
    }

    /// Schedules a debounced async PTY resize outside GPUI prepaint (`design/workbench.md` Wave 3).
    pub fn schedule_debounced_term_resize(
        &mut self,
        cols: u16,
        rows: u16,
        cx: &mut Context<'_, Self>,
    ) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let c = cols.clamp(MIN_TERM_COLS as u16, MAX_TERM_COLS as u16);
        let r = rows.clamp(MIN_TERM_ROWS as u16, MAX_TERM_ROWS as u16);
        let Some(sid) = self.selected_session.clone() else {
            return;
        };
        if self.last_term_dims.get(&sid).copied() == Some((c, r))
            || self.pending_term_resize_dims.as_ref() == Some(&(sid.clone(), c, r))
        {
            return;
        }
        self.pending_term_resize_seq = self.pending_term_resize_seq.wrapping_add(1);
        let seq = self.pending_term_resize_seq;
        self.pending_term_resize_dims = Some((sid.clone(), c, r));
        let debounce_ms = crate::gpui::pty::TERM_RESIZE_DEBOUNCE_MS;
        self.term_resize_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                cx.background_executor()
                    .timer(Duration::from_millis(debounce_ms))
                    .await;
                let Ok(dispatch_target) = this.update(cx, |view, cx| {
                    if view.pending_term_resize_seq != seq || view.shell.is_kiosk_tv() {
                        return None;
                    }
                    view.pending_term_resize_dims = None;
                    if view.last_term_dims.get(&sid).copied() == Some((c, r)) {
                        return None;
                    }
                    view.last_term_dims.insert(sid.clone(), (c, r));
                    view.terminal_emulators
                        .entry(sid.clone())
                        .or_insert_with(|| TerminalScreen::new(usize::from(c), usize::from(r)))
                        .resize(usize::from(c), usize::from(r));
                    view.mark_region_dirty(PartRegion::TerminalDock);
                    cx.notify();
                    if view.shell.live_state().connected {
                        if view.daemon_worker.is_some() {
                            let _ = view.submit_daemon_action(
                                DesktopLiveAction::ResizeSession(SessionResizeReq {
                                    session_id: sid.clone(),
                                    cols: c,
                                    rows: r,
                                }),
                                Some(sid),
                                false,
                            );
                            None
                        } else {
                            view.shell
                                .daemon_state_dir()
                                .map(|state_dir| (state_dir, sid.clone(), c, r))
                        }
                    } else {
                        None
                    }
                }) else {
                    return;
                };
                if let Some((state_dir, sid, c, r)) = dispatch_target {
                    let _ = cx
                        .background_executor()
                        .spawn(async move {
                            let _ = DesktopDaemonClient::new(state_dir).execute(
                                DesktopLiveAction::ResizeSession(SessionResizeReq {
                                    session_id: sid,
                                    cols: c,
                                    rows: r,
                                }),
                            );
                        })
                        .await;
                }
            },
        ));
    }

    /// Converts window pixel coordinates into `(row, col)` inside the terminal viewport.
    pub fn pixel_to_term_cell(&self, pos: gpui::Point<Pixels>) -> Option<(usize, usize)> {
        let bounds = self.last_term_bounds_cell.get().or(self.last_term_bounds)?;
        let (cell_w, line_h) = self.last_term_metrics_cell.get();
        let x: f32 = (pos.x - bounds.origin.x).into();
        let y: f32 = (pos.y - bounds.origin.y).into();
        let (pad_x, pad_y, _, _) =
            crate::gpui::tokens::pty_padding_insets_px(self.effective_density_metrics());
        let col = ((x - pad_x).max(0.0) / cell_w.max(4.0)).floor() as usize;
        let row = ((y - pad_y).max(0.0) / line_h.max(8.0)).floor() as usize;
        let sid = self.selected_session.as_deref()?;
        let term = self.terminal_emulators.get(sid)?;
        Some((
            row.min(term.rows().saturating_sub(1)),
            col.min(term.cols().saturating_sub(1)),
        ))
    }

    /// Scrolls the active terminal viewport by pixel delta (preserving fractional trackpad steps).
    pub fn scroll_active_terminal_px(&mut self, dy_px: f32) {
        self.term_scroll_accum_px += dy_px;
        let (_, line_h) = self.last_term_metrics_cell.get();
        let step = if line_h > 4.0 {
            line_h
        } else {
            crate::gpui::tokens::TERM_LINE_H
        };
        let lines = (self.term_scroll_accum_px / step).trunc() as isize;
        if lines == 0 {
            return;
        }
        self.term_scroll_accum_px -= (lines as f32) * step;
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            if lines > 0 {
                term.scroll_up(lines as usize);
            } else {
                term.scroll_down((-lines) as usize);
            }
        }
    }

    /// Returns the active terminal viewport to the live bottom row.
    pub fn snap_active_terminal_bottom(&mut self) {
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            term.snap_to_bottom();
        }
    }

    /// Copies the active terminal text selection, if any.
    pub fn copy_terminal_selection(&mut self) -> Option<String> {
        let (a, b) = self.term_selection?;
        let sid = self.selected_session.as_deref()?;
        let term = self.terminal_emulators.get(sid)?;
        let text = term.extract_selection(a, b);
        if text.is_empty() {
            None
        } else {
            self.status_message = format!("Copied {} chars.", text.len());
            Some(text)
        }
    }

    /// Sanitizes and pastes text into the focused terminal obeying DEC `?2004`.
    pub fn paste_into_terminal(&mut self, raw: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let bracketed = self
            .selected_session
            .as_deref()
            .and_then(|sid| self.terminal_emulators.get(sid))
            .is_some_and(TerminalScreen::bracketed_paste_enabled);
        let payload = format_pty_paste(raw, bracketed).map_err(SurfaceError::Platform)?;
        self.snap_active_terminal_bottom();
        self.send_session_input(payload)
    }

    /// Toggles or focuses the docked interactive terminal drawer.
    pub fn toggle_terminal_drawer(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks interactive terminal.".to_owned();
            return;
        }
        let t0 = std::time::Instant::now();
        let was_open = self.terminal_drawer_open;
        if !self.terminal_drawer_open {
            self.terminal_prior_input = self.active_input;
            self.push_focus_frame(PartRegion::MainStage, self.current_drawer_tool());
            self.terminal_drawer_open = true;
            if self.shell.live_state().connected && self.selected_session.is_none() {
                let _ = self.spawn_shell_session();
            } else if let Some(sid) = self.selected_session.clone() {
                self.ensure_terminal_emulator(&sid);
                self.queue_session_read_v2(&sid);
            }
            self.active_input = InputTarget::TerminalLive;
            self.status_message = "Terminal focused.".to_owned();
        } else if self.active_input != InputTarget::TerminalLive {
            self.terminal_prior_input = self.active_input;
            self.active_input = InputTarget::TerminalLive;
            self.status_message = "Terminal focused.".to_owned();
        } else {
            self.terminal_drawer_open = false;
            let _ = self.restore_focus_frame();
            self.active_input = self.terminal_prior_input;
            self.terminal_prior_input = InputTarget::None;
            self.status_message = "Terminal hidden.".to_owned();
        }
        self.mark_region_dirty(PartRegion::TerminalDock);
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let ts_ms = u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !was_open && self.terminal_drawer_open {
            self.shell
                .record_shell_perf(srx_kit::ShellPerfMetric::DrawerOpenUs, elapsed_us, ts_ms);
        } else if was_open && !self.terminal_drawer_open {
            let _ = self.shell.sample_and_enforce_pss_budget(
                self.inspector_open || self.terminal_drawer_open,
                ts_ms,
            );
        }
    }

    /// Attaches a GPUI [`FocusHandle`] created inside a live window context.
    pub fn set_focus_handle(&mut self, handle: FocusHandle) {
        self.focus_handle = Some(handle);
    }

    /// Toggles collapsed state for an explorer directory path and returns `true` if now collapsed.
    pub fn toggle_dir_collapsed(&mut self, dir: &str) -> bool {
        if self.collapsed_dirs.contains(dir) {
            self.collapsed_dirs.remove(dir);
            false
        } else {
            self.collapsed_dirs.insert(dir.to_owned());
            true
        }
    }

    /// Runs deferred initial `sync_daemon()` and `workspace.rescan()` after frame 0 (`FF-175`).
    pub fn run_deferred_initial_sync(&mut self) {
        if !self.pending_deferred_sync {
            return;
        }
        self.pending_deferred_sync = false;
        if self.shell.daemon_state_dir().is_some() {
            match self.shell.sync_daemon() {
                Ok(state) => {
                    self.selected_worktree = state.worktrees.first().map(|w| w.id.clone());
                    self.selected_run = state.runs.first().map(|r| r.id.clone());
                    self.selected_session = state.sessions.first().map(|s| s.session_id.clone());
                    self.status_message = format!(
                        "Synced srxd: {} worktrees, {} sessions.",
                        state.worktrees.len(),
                        state.sessions.len()
                    );
                    self.observe_quota_rotation();
                }
                Err(_) => {
                    self.status_message = "Daemon offline. Click Refresh to retry.".to_owned();
                }
            }
        }
        if self.workspace.root.is_some() {
            match self.workspace.rescan() {
                Ok(count) => {
                    if self.status_message.starts_with("No daemon path set.")
                        || self.status_message.starts_with("Connecting")
                    {
                        self.status_message = format!("Indexed {count} workspace files.");
                    }
                }
                Err(err) => {
                    self.status_message = format!("Workspace scan failed: {err}");
                }
            }
        }
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    pub(crate) fn apply_action_status(&mut self, res: Result<(), SurfaceError>) {
        if let Err(err) = res {
            self.status_message = format!("Action failed: {err}");
            self.mark_region_dirty(PartRegion::StatusBar);
        }
    }

    /// Creates a desktop view with an optional workspace root and verified sidecar font profile.
    pub fn with_workspace_and_fonts(
        state_dir: Option<std::path::PathBuf>,
        workspace_root: Option<std::path::PathBuf>,
        kiosk_tv: bool,
        theme_id: srx_icons::theme::ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[std::path::PathBuf],
    ) -> Self {
        Self::with_workspace_and_fonts_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            font_profile,
            font_dirs,
            false,
        )
    }

    /// Creates a desktop view with sidecar fonts while deferring daemon and workspace scans off frame 0 (`FF-175`).
    #[allow(clippy::too_many_arguments)]
    pub fn with_workspace_and_fonts_deferred(
        state_dir: Option<std::path::PathBuf>,
        workspace_root: Option<std::path::PathBuf>,
        kiosk_tv: bool,
        theme_id: srx_icons::theme::ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[std::path::PathBuf],
    ) -> Self {
        Self::with_workspace_and_fonts_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            font_profile,
            font_dirs,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_workspace_and_fonts_inner(
        state_dir: Option<std::path::PathBuf>,
        workspace_root: Option<std::path::PathBuf>,
        kiosk_tv: bool,
        theme_id: srx_icons::theme::ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[std::path::PathBuf],
        defer_initial_sync: bool,
    ) -> Self {
        let mut view = Self::with_workspace_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            defer_initial_sync,
        );
        if let Some(slug) = font_profile {
            let fp = view.shell.apply_font_profile(slug, font_dirs);
            view.status_message = match fp.fallback_reason {
                Some(reason) => format!(
                    "Font: {} (fallback: {})",
                    fp.effective.as_str(),
                    reason.as_str()
                ),
                None => format!(
                    "Font: {} ({} sidecars)",
                    fp.effective.as_str(),
                    fp.sidecar_fonts.len()
                ),
            };
        }
        view.observe_quota_rotation();
        view
    }
}

fn split_tree_contains_tab(node: &srx_kit::SplitNode, rel_path: &str) -> bool {
    match node {
        srx_kit::SplitNode::Leaf(pane) => pane.tabs.iter().any(|t| t.rel_path == rel_path),
        srx_kit::SplitNode::Split { children, .. } => children
            .iter()
            .any(|c| split_tree_contains_tab(c, rel_path)),
    }
}
