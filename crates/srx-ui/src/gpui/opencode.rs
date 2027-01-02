//! Unified chat session, composer, pairing QR, and marketplace RPC methods for
//! [`SharbhDesktopView`] (`design/reliability.md` Phase 3 Slice 2).

use crate::daemon::DesktopDaemonClient;
use crate::gpui_app::{SettingsSection, SharbhDesktopView};

impl SharbhDesktopView {
    pub(crate) fn oc_refresh_all(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let show_archived = self.oc.show_archived;
            let active_sid = self.oc.active_session_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                let pins = client
                    .sync_pins(&srx_proto::PinSyncReq::default())
                    .ok()
                    .map(|p| p.pinned_ids);
                let comments = client.list_diff_comments(None).ok();
                let machines = client.list_machines().ok();
                let auth_accounts = client
                    .auth_provider(&srx_proto::AuthProviderReq {
                        action: "list".to_owned(),
                        provider_id: None,
                        account_label: None,
                        keyring_ref: None,
                    })
                    .ok()
                    .map(|a| a.accounts);
                let settings = client.get_settings().ok();
                let detail = active_sid
                    .as_deref()
                    .and_then(|sid| client.get_chat_session(sid).ok());
                Box::new(move |view| {
                    if let Some(v) = sessions {
                        view.oc.sessions = v;
                    }
                    if let Some(v) = pins {
                        view.oc.pinned_ids = v;
                    }
                    if let Some(v) = comments {
                        view.oc.diff_comments = v;
                        view.sync_resolved_comments_from_records();
                    }
                    if let Some(v) = machines {
                        view.oc.machines = v;
                    }
                    if let Some(v) = auth_accounts {
                        view.oc.auth_accounts = v;
                    }
                    if let Some(s) = settings {
                        view.oc.agent_mode = s.default_agent_mode;
                        view.oc.chat_composer.active_mode =
                            if view.oc.agent_mode.eq_ignore_ascii_case("Plan") {
                                srx_kit::ChatMode::Plan
                            } else if view.oc.agent_mode.eq_ignore_ascii_case("Orchestrator") {
                                srx_kit::ChatMode::Orchestrator
                            } else {
                                srx_kit::ChatMode::Agent
                            };
                        view.oc.delivery_mode =
                            if s.default_prompt_delivery.eq_ignore_ascii_case("queue") {
                                srx_proto::InboxDeliveryMode::Queue
                            } else {
                                srx_proto::InboxDeliveryMode::Steer
                            };
                        view.oc.settings.compaction_buffer_pct = s.compaction_buffer_pct;
                        view.oc.settings.theme_slug = s.theme_slug;
                        view.oc.settings.diff_mode = if s.diff_mode.eq_ignore_ascii_case("split") {
                            crate::opencode_desk::DiffViewMode::Split
                        } else {
                            crate::opencode_desk::DiffViewMode::Unified
                        };
                        view.oc.show_thinking = s.show_thinking;
                        view.oc.settings.two_phase_revert = s.two_phase_revert;
                        view.oc.settings.voice_safety_gate = s.voice_safety_gate;
                        view.oc.keymap_mode = match s.keymap_mode.as_str() {
                            "vim" => srx_editor::KeymapMode::Vim,
                            "helix" => srx_editor::KeymapMode::Helix,
                            _ => srx_editor::KeymapMode::Cua,
                        };
                    }
                    if let Some(d) = detail {
                        view.oc.nodes = d.nodes;
                        view.oc.inbox = d.inbox;
                    }
                    view.status_message = format!(
                        "Synced OpenCode state: {} sessions, {} pins, {} comments, {} machines, {} auth refs.",
                        view.oc.sessions.len(),
                        view.oc.pinned_ids.len(),
                        view.oc.diff_comments.len(),
                        view.oc.machines.len(),
                        view.oc.auth_accounts.len()
                    );
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to sync srxd.".to_owned();
    }

    pub(crate) fn canonical_desktop_repo_id(root: Option<&std::path::Path>) -> Option<String> {
        let canon = std::fs::canonicalize(root?).ok()?;
        if !canon.is_dir() {
            return None;
        }
        canon.parent()?;
        canon.to_str().map(ToOwned::to_owned)
    }

    pub(crate) fn finish_chat_turn_timeline(&mut self, assistant_text: &str) {
        if !assistant_text.trim().is_empty() && !self.chat_turn_streamed_delta {
            self.chat_timeline.push_delta(assistant_text);
            self.chat_timeline.seal_turn();
        } else if self.chat_timeline.has_streaming_tail() {
            self.chat_timeline.seal_turn();
        }
        self.chat_turn_streamed_delta = false;
    }

    pub fn oc_create_session(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let agent_mode = self.oc.agent_mode.clone();
            let repo_id = Self::canonical_desktop_repo_id(self.workspace.root.as_deref());
            let worktree_id = self.selected_worktree.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .create_chat_session(&srx_proto::ChatSessionCreateReq {
                        agent_mode: Some(agent_mode),
                        repo_id,
                        worktree_id,
                        ..srx_proto::ChatSessionCreateReq::default()
                    })
                    .map(|created| (created.session_id, client.list_chat_sessions().ok()));
                Box::new(move |view| match result {
                    Ok((sid, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        view.oc.nodes.clear();
                        view.oc.inbox.clear();
                        view.chat_timeline.clear();
                        view.chat_turn_streamed_delta = false;
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                            view.persist_session_headers_best_effort();
                        }
                        view.status_message = format!("Created session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Create session failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to create sessions.".to_owned();
    }

    pub(crate) fn oc_compact(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let target_ratio_pct = self.oc.settings.compaction_buffer_pct;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .compact_chat(&srx_proto::ChatCompactReq {
                        session_id: sid.clone(),
                        target_ratio_pct: Some(target_ratio_pct),
                    })
                    .map(|r| {
                        let nodes = client.get_chat_session(&sid).ok().map(|d| d.nodes);
                        (r.compacted_nodes, r.saved_tokens, nodes)
                    });
                Box::new(move |view| match result {
                    Ok((compacted_nodes, saved_tokens, nodes)) => {
                        if let Some(n) = nodes {
                            view.oc.nodes = n;
                        }
                        view.status_message = format!(
                            "Compacted {compacted_nodes} node(s), saved {saved_tokens} tokens."
                        );
                    }
                    Err(e) => view.status_message = format!("Compact failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to compact.".to_owned();
    }

    pub(crate) fn oc_persist_opencode_settings(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let delivery = match self.oc.delivery_mode {
                srx_proto::InboxDeliveryMode::Steer => "steer",
                srx_proto::InboxDeliveryMode::Queue => "queue",
            };
            let diff_mode = match self.oc.settings.diff_mode {
                crate::opencode_desk::DiffViewMode::Unified => "unified",
                crate::opencode_desk::DiffViewMode::Split => "split",
            };
            let keymap_mode = match self.oc.keymap_mode {
                srx_editor::KeymapMode::Vim => "vim",
                srx_editor::KeymapMode::Helix => "helix",
                srx_editor::KeymapMode::Cua => "cua",
            };
            let req = srx_proto::AntigravitySettingsUpdateReq {
                default_agent_mode: Some(self.oc.agent_mode.clone()),
                default_prompt_delivery: Some(delivery.to_owned()),
                compaction_buffer_pct: Some(self.oc.settings.compaction_buffer_pct),
                theme_slug: Some(self.oc.settings.theme_slug.clone()),
                diff_mode: Some(diff_mode.to_owned()),
                show_thinking: Some(self.oc.show_thinking),
                keymap_mode: Some(keymap_mode.to_owned()),
                two_phase_revert: Some(self.oc.settings.two_phase_revert),
                voice_safety_gate: Some(self.oc.settings.voice_safety_gate),
                ..srx_proto::AntigravitySettingsUpdateReq::default()
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let err = client.update_settings(&req).err().map(|e| e.to_string());
                Box::new(move |view| {
                    if let Some(e) = err {
                        view.status_message = format!("OpenCode settings save failed: {e}");
                    }
                })
            });
        }
    }

    /// Toggles OpenCode diff view mode (`Unified` <-> `Split`) and persists settings to `srxd`.
    pub fn oc_toggle_diff_mode(&mut self) -> crate::opencode_desk::DiffViewMode {
        let next = match self.oc.settings.diff_mode {
            crate::opencode_desk::DiffViewMode::Unified => {
                crate::opencode_desk::DiffViewMode::Split
            }
            crate::opencode_desk::DiffViewMode::Split => {
                crate::opencode_desk::DiffViewMode::Unified
            }
        };
        self.oc.settings.diff_mode = next;
        self.oc_persist_opencode_settings();
        self.status_message = match next {
            crate::opencode_desk::DiffViewMode::Split => "Diff view mode: Split.".to_owned(),
            crate::opencode_desk::DiffViewMode::Unified => "Diff view mode: Unified.".to_owned(),
        };
        next
    }

    /// Selects the active page inside the 14-category OpenCode Settings hub.
    pub fn oc_select_settings_page(&mut self, page: crate::opencode_desk::OpenCodeSettingsPage) {
        self.oc.settings.active_page = page;
        self.status_message = format!("OpenCode Settings: {}.", page.label());
    }

    /// Toggles prompt delivery mode (`Steer` <-> `Queue`) and persists settings to `srxd`.
    pub fn oc_toggle_delivery_mode(&mut self) -> srx_proto::InboxDeliveryMode {
        self.oc.delivery_mode = match self.oc.delivery_mode {
            srx_proto::InboxDeliveryMode::Steer => srx_proto::InboxDeliveryMode::Queue,
            srx_proto::InboxDeliveryMode::Queue => srx_proto::InboxDeliveryMode::Steer,
        };
        self.oc_persist_opencode_settings();
        self.status_message = format!("Delivery mode: {:?}.", self.oc.delivery_mode);
        self.oc.delivery_mode
    }

    /// Cycles compaction buffer (`10 -> 15 -> 20 -> 30`) and persists settings to `srxd`.
    pub fn oc_cycle_compaction_buffer(&mut self) -> u8 {
        let pct = self.oc.cycle_compaction_buffer();
        self.oc_persist_opencode_settings();
        self.status_message = format!("Compaction buffer: {pct}%.");
        pct
    }

    /// Toggles thinking block visibility and persists settings to `srxd`.
    pub fn oc_toggle_show_thinking(&mut self) -> bool {
        self.oc.show_thinking = !self.oc.show_thinking;
        self.oc_persist_opencode_settings();
        self.status_message = format!("Thinking blocks: {}.", self.oc.show_thinking);
        self.oc.show_thinking
    }

    /// Toggles two-phase shadow-Git revert and persists settings to `srxd`.
    pub fn oc_toggle_two_phase_revert(&mut self) -> bool {
        self.oc.settings.two_phase_revert = !self.oc.settings.two_phase_revert;
        self.oc_persist_opencode_settings();
        self.status_message = format!("Two-phase revert: {}.", self.oc.settings.two_phase_revert);
        self.oc.settings.two_phase_revert
    }

    /// Toggles the voice safety confirmation gate and persists settings to `srxd`.
    pub fn oc_toggle_voice_safety_gate(&mut self) -> bool {
        self.oc.settings.voice_safety_gate = !self.oc.settings.voice_safety_gate;
        self.oc_persist_opencode_settings();
        self.status_message = format!("Voice safety gate: {}.", self.oc.settings.voice_safety_gate);
        self.oc.settings.voice_safety_gate
    }

    /// Toggles desktop notifications for OpenCode events.
    pub fn oc_toggle_notifications(&mut self) -> bool {
        self.oc.settings.notifications_enabled = !self.oc.settings.notifications_enabled;
        self.status_message = format!(
            "Desktop notifications: {}.",
            self.oc.settings.notifications_enabled
        );
        self.oc.settings.notifications_enabled
    }

    /// Toggles the prompt send shortcut between `Mod+Enter` and `Enter`.
    pub fn oc_toggle_send_shortcut(&mut self) -> String {
        let next = self.oc.toggle_send_shortcut().to_owned();
        self.status_message = format!("Send shortcut: {next}.");
        next
    }

    /// Cycles reasoning effort across configured levels.
    pub fn oc_cycle_reasoning_effort(&mut self) -> crate::opencode_desk::ReasoningEffort {
        self.oc.settings.reasoning_effort = self.oc.settings.reasoning_effort.cycle();
        self.status_message = format!(
            "Reasoning effort: {}.",
            self.oc.settings.reasoning_effort.label()
        );
        self.oc.settings.reasoning_effort
    }

    /// Cycles OpenCode keymap mode (`Cua -> Vim -> Helix -> Cua`) and persists settings to `srxd`.
    pub fn oc_cycle_keymap_mode(&mut self) -> srx_editor::KeymapMode {
        self.oc.keymap_mode = match self.oc.keymap_mode {
            srx_editor::KeymapMode::Cua => srx_editor::KeymapMode::Vim,
            srx_editor::KeymapMode::Vim => srx_editor::KeymapMode::Helix,
            srx_editor::KeymapMode::Helix => srx_editor::KeymapMode::Cua,
        };
        self.oc_persist_opencode_settings();
        self.status_message = format!("Keymap mode: {:?}.", self.oc.keymap_mode);
        self.oc.keymap_mode
    }

    /// Toggles resolved state for one hash-anchored diff comment and syncs to `srxd` when connected.
    pub fn oc_toggle_resolve_diff_comment(&mut self, annotation_id: String) -> bool {
        let resolved = self.oc.toggle_resolve_comment(&annotation_id);
        if let Some(comment) = self
            .oc
            .diff_comments
            .iter_mut()
            .find(|c| c.annotation_id == annotation_id)
        {
            comment.resolved = resolved;
        }
        self.status_message = if resolved {
            format!("Resolved comment {annotation_id}.")
        } else {
            format!("Reopened comment {annotation_id}.")
        };
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let aid = annotation_id;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let err = client
                    .resolve_diff_comment(&srx_proto::DiffCommentResolveReq {
                        annotation_id: aid,
                        resolved,
                    })
                    .err()
                    .map(|e| e.to_string());
                Box::new(move |view| {
                    if let Some(e) = err {
                        view.status_message = format!("Diff comment resolve failed: {e}");
                    }
                })
            });
        }
        resolved
    }

    /// Opens the inline hash-anchored diff comment composer and focuses its draft input.
    pub fn oc_open_diff_comment_composer(
        &mut self,
        file_path: Option<String>,
        line: Option<u32>,
    ) -> Result<(), srx_kit::SurfaceError> {
        use crate::opencode_desk::OpenCodeDeskState;

        if self.shell.is_kiosk_tv() {
            return Err(srx_kit::SurfaceError::TvKioskReadOnly);
        }
        let target_path = file_path
            .as_deref()
            .and_then(OpenCodeDeskState::sanitize_diff_comment_path)
            .or_else(|| {
                self.shell
                    .diff_review
                    .hunks
                    .first()
                    .and_then(|h| OpenCodeDeskState::sanitize_diff_comment_path(&h.path))
            })
            .or_else(|| {
                self.workspace
                    .active_doc
                    .as_ref()
                    .and_then(|d| OpenCodeDeskState::sanitize_diff_comment_path(&d.rel_path))
            })
            .unwrap_or_else(|| "workspace".to_owned());
        let target_line = line
            .filter(|&l| l > 0)
            .or_else(|| {
                self.workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.cursor_line as u32).saturating_add(1))
            })
            .unwrap_or(1);
        self.oc.diff_comment_target_path = target_path;
        self.oc.diff_comment_target_line = target_line;
        self.oc.diff_comment_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OcDiffComment)
    }

    /// Closes the inline diff comment composer and clears its draft text.
    pub fn oc_close_diff_comment_composer(&mut self) {
        self.oc.diff_comment_composer_open = false;
        self.oc.diff_comment_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OcDiffComment {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Scrubs, inserts optimistically, and syncs a hash-anchored diff comment to `srxd`.
    pub fn oc_submit_diff_comment(
        &mut self,
    ) -> Result<srx_proto::DiffCommentRecord, srx_kit::SurfaceError> {
        use crate::opencode_desk::OpenCodeDeskState;
        use srx_editor::TextBuffer as _;

        if self.shell.is_kiosk_tv() {
            return Err(srx_kit::SurfaceError::TvKioskReadOnly);
        }
        let body = crate::gpui::daemon_bridge::scrub_mcp_text_bounded(
            self.oc.diff_comment_draft.trim(),
            16_384,
        );
        let body = body.trim().to_owned();
        if body.is_empty() {
            self.status_message = "Comment body cannot be empty.".to_owned();
            return Err(srx_kit::SurfaceError::Platform(
                "comment body cannot be empty".to_owned(),
            ));
        }
        let file_path =
            OpenCodeDeskState::sanitize_diff_comment_path(&self.oc.diff_comment_target_path)
                .or_else(|| {
                    self.shell
                        .diff_review
                        .hunks
                        .first()
                        .and_then(|h| OpenCodeDeskState::sanitize_diff_comment_path(&h.path))
                })
                .or_else(|| {
                    self.workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| OpenCodeDeskState::sanitize_diff_comment_path(&d.rel_path))
                })
                .unwrap_or_else(|| "workspace".to_owned());
        let line = self.oc.diff_comment_target_line.max(1);
        let content_hash = self
            .workspace
            .active_doc
            .as_ref()
            .filter(|d| d.rel_path == file_path)
            .and_then(|d| {
                let text = d
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()?;
                let line_text = text.lines().nth((line - 1) as usize)?;
                Some(line_text.to_owned())
            })
            .or_else(|| {
                let root = self.workspace.root.as_ref()?;
                let path = root.join(&file_path);
                let text = std::fs::read_to_string(path).ok()?;
                text.lines().nth((line - 1) as usize).map(str::to_owned)
            })
            .map(|slice| {
                let prefix = srx_editor::compute_line_blake3_prefix(&slice);
                let mut hex = String::with_capacity(19);
                hex.push_str("b3:");
                for b in prefix {
                    let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
                }
                hex
            })
            .unwrap_or_else(|| {
                srx_policy::hub::sha256_hex_lower(format!("{file_path}:{line}:{body}").as_bytes())
            });
        let line_blake3_prefix_hex: String = content_hash
            .strip_prefix("b3:")
            .unwrap_or(&content_hash)
            .chars()
            .take(16)
            .collect();
        let optimistic_id = format!("local-comment-{}", self.oc.diff_comments.len() + 1);
        let session_id = self.oc.active_session_id.clone();
        let worktree_id = self.active_worktree_id();
        let record = srx_proto::DiffCommentRecord {
            annotation_id: optimistic_id.clone(),
            file_path: file_path.clone(),
            base_oid_hex: content_hash.clone(),
            line_start: line,
            line_end: line,
            line_blake3_prefix_hex,
            trust_rank: 3,
            author: "desktop".to_owned(),
            body: body.clone(),
            created_ns: 0,
            resolved: false,
            session_id: session_id.clone(),
            worktree_id: worktree_id.clone(),
            anchor_status: Some("exact".to_owned()),
            anchored_line_start: Some(line),
            anchored_line_end: Some(line),
        };
        self.oc.diff_comments.push(record.clone());
        self.oc_close_diff_comment_composer();
        self.status_message = format!("Added review comment on {file_path}:L{line}.");
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let req = srx_proto::DiffCommentAddReq {
                worktree_id,
                file_path,
                content_hash,
                line_start: line,
                line_end: line,
                author: "desktop".to_owned(),
                body,
                session_id,
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.add_diff_comment(&req);
                Box::new(move |view| match result {
                    Ok(saved) => {
                        if let Some(slot) = view
                            .oc
                            .diff_comments
                            .iter_mut()
                            .find(|c| c.annotation_id == optimistic_id)
                        {
                            *slot = saved.clone();
                        } else {
                            view.oc.diff_comments.push(saved.clone());
                        }
                        view.status_message = format!(
                            "Saved review comment {} on {}:L{}.",
                            saved.annotation_id, saved.file_path, saved.line_start
                        );
                    }
                    Err(e) => {
                        view.status_message = format!("Diff comment save failed: {e}");
                    }
                })
            });
        }
        Ok(record)
    }

    /// Sends a hash-anchored diff comment to the active agent's durable `session_inbox`.
    pub fn oc_send_diff_comment_to_agent(&mut self, annotation_id: String) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Refused: kiosk TV is read-only.".to_owned();
            return;
        }
        let Some(session_id) = self.oc.active_session_id.clone() else {
            self.status_message = "Select an active agent session before sending.".to_owned();
            return;
        };
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let req = srx_proto::DiffCommentSendReq {
                annotation_id: annotation_id.clone(),
                session_id,
                delivery_mode: srx_proto::InboxDeliveryMode::Steer,
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.send_diff_comment(&req);
                Box::new(move |view| match result {
                    Ok(resp) => {
                        if let Some(slot) = view
                            .oc
                            .diff_comments
                            .iter_mut()
                            .find(|c| c.annotation_id == resp.annotation_id)
                        {
                            slot.anchor_status = Some(resp.anchor_status.clone());
                            slot.anchored_line_start = Some(resp.line_start);
                            slot.anchored_line_end = Some(resp.line_end);
                        }
                        view.status_message = format!(
                            "Sent diff comment {} to agent inbox #{} ({}, L{}).",
                            resp.annotation_id, resp.inbox_id, resp.anchor_status, resp.line_start
                        );
                    }
                    Err(e) => {
                        view.status_message = format!("Diff comment send failed: {e}");
                    }
                })
            });
            return;
        }
        self.status_message = "Daemon offline: connect before sending diff comments.".to_owned();
    }

    pub(crate) fn oc_cycle_agent_mode(&mut self) {
        self.oc.agent_mode = match self.oc.agent_mode.as_str() {
            "Build" => "Orchestrator".to_owned(),
            "Orchestrator" => "Plan".to_owned(),
            "Plan" => "General".to_owned(),
            "General" => "Explore".to_owned(),
            _ => "Build".to_owned(),
        };
        self.oc.chat_composer.active_mode = if self.oc.agent_mode.eq_ignore_ascii_case("Plan") {
            srx_kit::ChatMode::Plan
        } else if self.oc.agent_mode.eq_ignore_ascii_case("Orchestrator") {
            srx_kit::ChatMode::Orchestrator
        } else {
            srx_kit::ChatMode::Agent
        };
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let agent_mode = self.oc.agent_mode.clone();
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let sessions = if client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: sid,
                        title: None,
                        archived: None,
                        agent_mode: Some(agent_mode),
                    })
                    .is_ok()
                {
                    client.list_chat_sessions_with_archived(show_archived).ok()
                } else {
                    None
                };
                Box::new(move |view| {
                    if let Some(s) = sessions {
                        view.oc.sessions = s;
                    }
                })
            });
        }
        self.status_message = format!("OpenCode agent mode: {}.", self.oc.agent_mode);
    }

    pub fn oc_rename_session(&mut self, title: String) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let Some(clean) = crate::opencode_desk::OpenCodeDeskState::sanitize_session_title(&title)
        else {
            self.status_message = "Rename refused: title is empty or invalid.".to_owned();
            return false;
        };
        let Some(sid) = self.oc.active_session_id.clone() else {
            self.status_message = "No active session to rename.".to_owned();
            return false;
        };
        for s in &mut self.oc.sessions {
            if s.session_id == sid {
                s.title = clean.clone();
            }
        }
        self.persist_session_headers_best_effort();
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let show_archived = self.oc.show_archived;
            let req_sid = sid.clone();
            let req_title = clean.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: req_sid,
                        title: Some(req_title),
                        archived: None,
                        agent_mode: None,
                    })
                    .map(|updated| {
                        let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                        (updated.session_id, updated.title, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((session_id, title, sessions)) => {
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                            view.persist_session_headers_best_effort();
                        }
                        view.status_message = format!("Renamed {session_id} -> {title}.");
                    }
                    Err(e) => view.status_message = format!("Rename failed: {e}"),
                })
            });
            return true;
        }
        self.status_message = format!("Renamed {sid} -> {clean}.");
        true
    }

    /// Opens the inline session rename composer seeded with the active session title.
    pub fn oc_open_rename_composer(&mut self) -> Result<(), srx_kit::SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(srx_kit::SurfaceError::TvKioskReadOnly);
        }
        let Some(sid) = self.oc.active_session_id.clone() else {
            self.status_message = "No active session to rename.".to_owned();
            return Ok(());
        };
        let current_title = self
            .oc
            .sessions
            .iter()
            .find(|s| s.session_id == sid)
            .map(|s| s.title.clone())
            .unwrap_or_default();
        self.oc_close_move_composer();
        self.oc.rename_draft = current_title;
        self.oc.rename_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OcSessionRename)
    }

    /// Closes the inline session rename composer and clears its draft buffer.
    pub fn oc_close_rename_composer(&mut self) {
        self.oc.rename_composer_open = false;
        self.oc.rename_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OcSessionRename {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Validates and submits the inline session rename draft.
    pub fn oc_submit_session_rename(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            return false;
        }
        let draft = self.oc.rename_draft.clone();
        if self.oc_rename_session(draft) {
            self.oc_close_rename_composer();
            true
        } else {
            false
        }
    }

    /// Opens the inline session move composer seeded with the active session repo id.
    pub fn oc_open_move_composer(&mut self) -> Result<(), srx_kit::SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(srx_kit::SurfaceError::TvKioskReadOnly);
        }
        let Some(sid) = self.oc.active_session_id.clone() else {
            self.status_message = "No active session to move.".to_owned();
            return Ok(());
        };
        let current_repo = self
            .oc
            .sessions
            .iter()
            .find(|s| s.session_id == sid)
            .map(|s| s.repo_id.clone())
            .unwrap_or_default();
        self.oc_close_rename_composer();
        self.oc.move_draft = current_repo;
        self.oc.move_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OcSessionMove)
    }

    /// Closes the inline session move composer and clears its draft buffer.
    pub fn oc_close_move_composer(&mut self) {
        self.oc.move_composer_open = false;
        self.oc.move_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OcSessionMove {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Validates and submits the inline session move draft.
    pub fn oc_submit_session_move(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            return false;
        }
        let draft = self.oc.move_draft.clone();
        if self.oc_move_session(draft) {
            self.oc_close_move_composer();
            true
        } else {
            false
        }
    }

    pub fn oc_unarchive_session(&mut self, session_id: String) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        self.oc.archived_session_ids.remove(&session_id);
        for s in &mut self.oc.sessions {
            if s.session_id == session_id {
                s.archived = false;
            }
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id,
                        title: None,
                        archived: Some(false),
                        agent_mode: None,
                    })
                    .map(|restored| {
                        let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                        (restored.session_id, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((sid, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                            view.persist_session_headers_best_effort();
                        }
                        view.status_message = format!("Restored session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Restore failed: {e}"),
                })
            });
            return;
        }
        self.status_message = format!("Restored session {session_id}.");
    }

    pub fn oc_toggle_show_archived(&mut self) {
        self.oc.show_archived = !self.oc.show_archived;
        if self.shell.daemon_state_dir().is_some() {
            self.oc_refresh_all();
        } else {
            self.status_message = if self.oc.show_archived {
                "Showing archived sessions.".to_owned()
            } else {
                "Hiding archived sessions.".to_owned()
            };
        }
    }

    pub fn oc_import_session(&mut self, snapshot_json: String) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let snapshot: srx_proto::ChatSessionExportResp =
                match serde_json::from_str(&snapshot_json) {
                    Ok(v) => v,
                    Err(e) => {
                        self.status_message = format!("Invalid session snapshot JSON: {e}");
                        return;
                    }
                };
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.import_chat_session(&snapshot).map(|imported| {
                    let sid = imported.session_id;
                    let detail = client.get_chat_session(&sid).ok();
                    let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                    (sid, detail, sessions)
                });
                Box::new(move |view| match result {
                    Ok((sid, detail, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Imported session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Import failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to import sessions.".to_owned();
    }

    /// Puts unsent prompt text back into the composer. Web frames return as chips, so an
    /// edit of the text box cannot strip their untrusted markers.
    fn put_prompt_in_composer(&mut self, text: String) {
        if !srx_proto::contains_untrusted_web(&text) {
            self.oc.chat_composer.input = text;
            return;
        }
        let mut typed = Vec::new();
        for span in srx_proto::split_untrusted_web(&text) {
            match span {
                srx_proto::PromptSpan::Operator(part) if !part.trim().is_empty() => {
                    typed.push(part.trim());
                }
                srx_proto::PromptSpan::Operator(_) => {}
                srx_proto::PromptSpan::UntrustedWeb(frame) => {
                    // A full chip list keeps the frame in the text, so it is never lost.
                    if self
                        .chat_composer_model
                        .push_web_context_chip("untrusted web", frame.to_owned())
                        .is_err()
                    {
                        typed.push(frame);
                    }
                }
            }
        }
        self.oc.chat_composer.input = typed.join("\n\n");
    }

    /// Puts an unsent prompt back into the composer. The submit path cleared the composer
    /// first, so this never clobbers newer text. A `/btw` prompt keeps its prefix.
    fn restore_prompt_to_composer(&mut self, prompt: String, btw: bool) {
        let text = if btw {
            format!("/btw {prompt}")
        } else {
            prompt
        };
        self.put_prompt_in_composer(text);
    }

    /// Keeps a prompt that failed before srxd accepted it, so the text is never lost. It
    /// returns to the composer when its own session is active and the composer is free;
    /// otherwise it waits in a per-session draft (restored on switch) so two sessions never
    /// cross. `sid` is `None` only for a failed first send that had no session yet.
    fn keep_failed_prompt(&mut self, sid: Option<&str>, prompt: String, btw: bool, err: &str) {
        if !btw {
            self.chat_turn_streamed_delta = false;
        }
        let text = if btw {
            format!("/btw {prompt}")
        } else {
            prompt
        };
        let active_here = sid.is_none_or(|s| self.oc.active_session_id.as_deref() == Some(s));
        if active_here && self.oc.chat_composer.input.trim().is_empty() {
            self.put_prompt_in_composer(text);
            self.status_message = format!("Prompt failed: {err} (message kept in the composer)");
        } else if let Some(s) = sid {
            self.oc.pending_prompt_drafts.insert(s.to_owned(), text);
            self.status_message = format!("Prompt failed: {err} (message kept for session {s})");
        } else {
            self.last_submitted_prompt = Some(text);
            self.status_message = format!("Prompt failed: {err} (message kept)");
        }
    }

    fn apply_composer_mode_for_slash(&mut self, cmd: &str) {
        match cmd {
            "/plan" => {
                self.oc.chat_composer.active_mode = srx_kit::ChatMode::Plan;
                if !self.oc_set_agent_mode("Plan") {
                    self.oc.agent_mode = "Plan".to_owned();
                }
            }
            "/orchestrator" | "/orchestrate" => {
                self.oc.chat_composer.active_mode = srx_kit::ChatMode::Orchestrator;
                if !self.oc_set_agent_mode("Orchestrator") {
                    self.oc.agent_mode = "Orchestrator".to_owned();
                }
            }
            "/fast" => {
                self.oc.chat_composer.active_mode = srx_kit::ChatMode::Fast;
                // `oc_set_agent_mode` keeps Fast on the composer and falls back
                // daemon `agent_mode` to Build safely.
                if self.oc.agent_mode != "Build" {
                    let _ = self.oc_set_agent_mode("Build");
                }
            }
            _ => {}
        }
    }

    fn dispatch_live_prompt(&mut self, prompt: String) {
        let egress = self.effective_submit_egress_tier();
        if let Err(err) = crate::security::DropPasteGuard::new().validate_submit_text(
            &prompt,
            egress,
            self.pending_secret_override,
        ) {
            self.last_chat_error = Some(crate::gpui_app::ChatTurnErrorBanner {
                code: srx_proto::ChatErrorCode::PolicyBlocked,
                message: format!("Secret detected before send ({err})."),
                turn_id: None,
                allow_local_secret_override: egress == srx_proto::EgressTier::AirgapLocal,
            });
            self.status_message = format!("Blocked secret before send: {err}");
            return;
        }
        self.pending_secret_override = false;
        self.last_chat_error = None;
        self.last_submitted_prompt = Some(prompt.clone());
        if self.shell.daemon_state_dir().is_some() {
            self.chat_composer_model.set_streaming(true);
        }
        if self.oc.active_session_id.is_none() {
            self.oc_create_and_send_prompt(prompt, false);
        } else {
            self.oc_send_prompt(prompt, false);
        }
    }

    pub fn submit_chat_composer_live(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        let raw_inline = self.oc.chat_composer.input.trim().to_owned();
        // Page content waits for a real prompt, so a slash command neither carries nor drops it.
        let is_command = raw_inline.starts_with('/');
        let (chip_ids, chip_payloads): (Vec<u64>, Vec<String>) = self
            .chat_composer_model
            .chips()
            .iter()
            .filter(|c| !(is_command && srx_proto::contains_untrusted_web(&c.payload)))
            .map(|c| (c.id, c.payload.clone()))
            .unzip();
        let has_chips = !chip_payloads.is_empty();
        // `/attach <file>` inserts the workspace file reference the same way the
        // `@` typeahead does, because srxd drops ChatPromptReq file attachments.
        if let Some(arg) = raw_inline.strip_prefix("/attach")
            && (arg.is_empty() || arg.starts_with(char::is_whitespace))
        {
            let path = arg.trim();
            if path.is_empty() {
                self.status_message =
                    "Use /attach <file> to add a workspace file to your message.".to_owned();
            } else {
                match self.attach_reference_for(path) {
                    Ok(reference) => {
                        self.oc.chat_composer.input = format!("{reference} ");
                        self.oc.chat_composer.slash_menu_open = false;
                        self.oc.chat_composer.mention_menu_open = false;
                        self.status_message = format!(
                            "Added {path} to your message. The agent reads it from the workspace."
                        );
                    }
                    Err(msg) => self.status_message = msg,
                }
            }
            return;
        }
        let raw = if has_chips {
            let mut parts = Vec::new();
            if !raw_inline.is_empty() {
                parts.push(raw_inline.clone());
            }
            parts.extend(chip_payloads.iter().cloned());
            parts.join("\n\n")
        } else {
            raw_inline.clone()
        };
        if !raw.is_empty() && !raw.starts_with('/') {
            let egress = self.effective_submit_egress_tier();
            if let Err(err) = crate::security::DropPasteGuard::new().validate_submit_text(
                &raw,
                egress,
                self.pending_secret_override,
            ) {
                self.last_chat_error = Some(crate::gpui_app::ChatTurnErrorBanner {
                    code: srx_proto::ChatErrorCode::PolicyBlocked,
                    message: format!("Secret detected before send ({err})."),
                    turn_id: None,
                    allow_local_secret_override: egress == srx_proto::EgressTier::AirgapLocal,
                });
                self.status_message = format!("Blocked secret before send: {err}");
                return;
            }
            self.pending_secret_override = false;
            self.last_chat_error = None;
            self.last_submitted_prompt = Some(raw.clone());
        }
        if has_chips && is_command {
            for id in chip_ids {
                self.chat_composer_model.remove_chip(id);
            }
        } else if has_chips {
            self.chat_composer_model.clear();
        }
        let (cmd_head, cmd_rest) = match raw_inline.split_once(char::is_whitespace) {
            Some((h, r)) => (h, r.trim()),
            None => (raw_inline.as_str(), ""),
        };
        // Route `/plan`, `/orchestrator`, `/orchestrate`, and `/fast` to mode switching
        // and live `srxd` prompt dispatch instead of dropping prompts into local placeholder cards.
        if matches!(
            cmd_head,
            "/plan" | "/orchestrator" | "/orchestrate" | "/fast"
        ) {
            self.oc.chat_composer.input.clear();
            self.oc.chat_composer.slash_menu_open = false;
            self.oc.chat_composer.mention_menu_open = false;
            self.apply_composer_mode_for_slash(cmd_head);
            if cmd_rest.is_empty() && !has_chips {
                self.status_message = match cmd_head {
                    "/plan" => "Chat mode: Plan.".to_owned(),
                    "/orchestrator" | "/orchestrate" => "Chat mode: Orchestrator.".to_owned(),
                    _ => "Chat mode: Fast.".to_owned(),
                };
                return;
            }
            let mut prompt_parts = Vec::new();
            if !cmd_rest.is_empty() {
                prompt_parts.push(cmd_rest.to_owned());
            }
            if has_chips {
                prompt_parts.extend(chip_payloads);
            }
            self.dispatch_live_prompt(prompt_parts.join("\n\n"));
            return;
        }
        // Handle desktop drawer/editor/settings slash commands cleanly without fake cards.
        if !has_chips && !raw_inline.is_empty() {
            match cmd_head {
                "/terminal" if cmd_rest.is_empty() => {
                    self.oc.chat_composer.input.clear();
                    self.oc.chat_composer.slash_menu_open = false;
                    self.oc.chat_composer.mention_menu_open = false;
                    self.toggle_terminal_drawer();
                    return;
                }
                "/plugin" | "/plugins" if cmd_rest.is_empty() => {
                    self.oc.chat_composer.input.clear();
                    self.oc.chat_composer.slash_menu_open = false;
                    self.oc.chat_composer.mention_menu_open = false;
                    if let Err(err) = self.open_tool(srx_kit::ToolId::Plugins) {
                        self.status_message = format!("Plugins unavailable: {err}");
                    }
                    return;
                }
                "/schedule" if cmd_rest.is_empty() => {
                    self.oc.chat_composer.input.clear();
                    self.oc.chat_composer.slash_menu_open = false;
                    self.oc.chat_composer.mention_menu_open = false;
                    if let Err(err) = self.open_tool(srx_kit::ToolId::BackgroundTasks) {
                        self.status_message = format!("Schedules unavailable: {err}");
                    }
                    return;
                }
                "/usage" if cmd_rest.is_empty() => {
                    self.oc.chat_composer.input.clear();
                    self.oc.chat_composer.slash_menu_open = false;
                    self.oc.chat_composer.mention_menu_open = false;
                    self.open_settings_section(SettingsSection::OpenCode);
                    self.oc_select_settings_page(
                        crate::opencode_desk::OpenCodeSettingsPage::Models,
                    );
                    return;
                }
                "/open" => {
                    self.oc.chat_composer.input.clear();
                    self.oc.chat_composer.slash_menu_open = false;
                    self.oc.chat_composer.mention_menu_open = false;
                    if cmd_rest.is_empty() {
                        self.status_message = "Usage: /open <rel_path>".to_owned();
                    } else if !is_confined_composer_rel_path(cmd_rest) {
                        self.status_message =
                            "Open path blocked: relative workspace path required.".to_owned();
                    } else if let Err(err) = self.open_workspace_file(cmd_rest) {
                        self.status_message = format!("Open failed: {err}");
                    }
                    return;
                }
                _ => {}
            }
        }
        // Expand custom slash commands from `.srx/commands/<slug>.md` or `.opencode/commands/<slug>.md`.
        if is_command
            && let Some(slug) = cmd_head.strip_prefix('/')
            && !is_reserved_desktop_slash(cmd_head)
            && is_valid_skill_slug(slug)
            && let Some(tpl) = self
                .workspace
                .root
                .as_deref()
                .and_then(|root| resolve_desktop_workspace_command(root, slug))
        {
            if self.shell.is_kiosk_tv() {
                self.status_message = "TV Kiosk is read-only.".to_owned();
                return;
            }
            if self.shell.daemon_state_dir().is_none() {
                self.status_message = format!("Offline: connect with --state-dir to run /{slug}.");
                return;
            }
            let rest = raw.strip_prefix(cmd_head).unwrap_or("").trim();
            let expanded = expand_desktop_command_template(&tpl.body, rest);
            let prompt = crate::gpui::daemon_bridge::scrub_mcp_text_bounded(&expanded, 46_080);
            if let Some(agent) = tpl.agent.as_deref() {
                let _ = self.oc_set_agent_mode(agent);
            }
            self.oc.chat_composer.input.clear();
            self.oc.chat_composer.slash_menu_open = false;
            self.oc.chat_composer.mention_menu_open = false;
            self.chat_composer_model.set_streaming(true);
            if self.oc.active_session_id.is_none() {
                self.oc_create_and_send_prompt(prompt, false);
            } else {
                self.oc_send_prompt(prompt, false);
            }
            return;
        }
        // Forward unknown `/<skill> ...` invocations matching a safe workspace skill
        // under `.agents/skills/<slug>/SKILL.md` live to `srxd`.
        if is_command
            && let Some(slug) = cmd_head.strip_prefix('/')
            && !is_reserved_desktop_slash(cmd_head)
            && is_valid_skill_slug(slug)
            && self
                .workspace
                .root
                .as_deref()
                .is_some_and(|root| discover_workspace_skills(root).iter().any(|s| s == slug))
        {
            self.oc.chat_composer.input.clear();
            self.oc.chat_composer.slash_menu_open = false;
            self.oc.chat_composer.mention_menu_open = false;
            self.dispatch_live_prompt(raw);
            return;
        }
        // Handle `/media` and `/browser` before local card fallback so live drawer
        // commands never drop placeholder workflow cards into the timeline.
        if let Some(arg) = raw.strip_prefix("/media")
            && (arg.is_empty() || arg.starts_with(char::is_whitespace))
        {
            self.oc.chat_composer.input.clear();
            self.oc.chat_composer.slash_menu_open = false;
            self.oc.chat_composer.mention_menu_open = false;
            let mut parts = arg.split_whitespace();
            let Some(rel_path) = parts.next() else {
                if let Err(err) = self.open_tool(srx_kit::ToolId::Media) {
                    self.status_message = format!("Media unavailable: {err}");
                }
                return;
            };
            if !is_confined_composer_rel_path(rel_path) {
                self.status_message =
                    "Media path blocked: relative workspace path required.".to_owned();
                return;
            }
            let page_index = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&p| p >= 1)
                .map_or(0, |p| p.saturating_sub(1).min(999));
            self.media_pdf_page = page_index;
            let _ = self.open_tool(srx_kit::ToolId::Media);
            let _ = self.render_workspace_media_page_async("", rel_path, 512, 512, page_index);
            return;
        }
        if let Some(arg) = raw.strip_prefix("/browser")
            && (arg.is_empty() || arg.starts_with(char::is_whitespace))
        {
            self.oc.chat_composer.input.clear();
            self.oc.chat_composer.slash_menu_open = false;
            self.oc.chat_composer.mention_menu_open = false;
            let trimmed = arg.trim();
            if trimmed.is_empty() {
                if let Err(err) = self.open_tool(srx_kit::ToolId::Browser) {
                    self.status_message = format!("Browser unavailable: {err}");
                }
                return;
            }
            if matches!(trimmed, "list" | "back" | "forward" | "reload") {
                let _ = self.browser_history_async(trimmed);
                return;
            }
            if trimmed == "close" {
                let _ = self.browser_close_async();
                return;
            }
            if let Some(rest) = trimmed.strip_prefix("resize ") {
                let mut parts = rest.split_whitespace();
                if let (Some(w_raw), Some(h_raw)) = (parts.next(), parts.next())
                    && let (Ok(w), Ok(h)) = (w_raw.parse::<u32>(), h_raw.parse::<u32>())
                    && (1..=4096).contains(&w)
                    && (1..=4096).contains(&h)
                {
                    let _ = self.browser_resize_async(w, h);
                } else {
                    self.status_message = "Usage: /browser resize <1..=4096> <1..=4096>".to_owned();
                }
                return;
            }
            if let Some(rest) = trimmed.strip_prefix("input ") {
                let mut parts = rest.splitn(2, ' ');
                let kind = parts.next().unwrap_or("").trim().to_ascii_lowercase();
                let payload_json = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("{}")
                    .to_owned();
                if !matches!(kind.as_str(), "click" | "type" | "key" | "scroll" | "pinch") {
                    self.status_message =
                        "Browser input kind must be click, type, key, scroll, or pinch.".to_owned();
                    return;
                }
                if payload_json.len() > 4096
                    || payload_json.chars().any(srx_proto::is_invisible_or_control)
                {
                    self.status_message =
                        "Browser input payload exceeds 4096 bytes or contains invalid characters."
                            .to_owned();
                    return;
                }
                let _ = self.browser_input_async(srx_proto::BrowserInputReq {
                    profile: "default".to_owned(),
                    frame_epoch: self.browser_tool.frame_epoch,
                    kind,
                    payload_json,
                });
                return;
            }
            if let Err(err) = self.open_tool(srx_kit::ToolId::Browser) {
                self.status_message = format!("Browser unavailable: {err}");
                return;
            }
            if trimmed.len() <= 2048 && !trimmed.chars().any(srx_proto::is_invisible_or_control) {
                self.browser_tool.url = trimmed.to_owned();
                self.browser_navigate_active();
            } else {
                self.status_message =
                    "Browser URL exceeds 2048 bytes or contains invalid characters.".to_owned();
            }
            return;
        }
        let local_status = self.oc.submit_chat_composer();
        if !has_chips
            && let Some(arg) = raw.strip_prefix("/design")
            && (arg.is_empty() || arg.starts_with(char::is_whitespace))
        {
            let trimmed = arg.trim();
            if let Some(rest) = trimmed.strip_prefix("sourcemap ") {
                let mut parts = rest.split_whitespace();
                let map_rel_path = parts.next().unwrap_or("");
                let line = parts
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let col = parts
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                if !is_confined_composer_rel_path(map_rel_path) {
                    self.status_message =
                        "Invalid sourcemap path: relative workspace path required.".to_owned();
                    return;
                }
                let _ = self.resolve_design_sourcemap_async("", map_rel_path, line, col);
                return;
            }
            let overlay_args = trimmed
                .strip_prefix("overlay")
                .map(str::trim)
                .unwrap_or(trimmed);
            let mut toggled = false;
            for tok in overlay_args.split_whitespace() {
                if let Some(ch) = match tok.to_ascii_uppercase().as_str() {
                    "A" => Some('A'),
                    "G" => Some('G'),
                    "D" => Some('D'),
                    _ => None,
                } && self.toggle_design_overlay_async(ch).is_some()
                {
                    toggled = true;
                }
            }
            if toggled {
                return;
            }
        }
        if raw == "/spaces"
            || raw == "/space"
            || raw.starts_with("/spaces ")
            || raw.starts_with("/space ")
        {
            if self.shell.is_kiosk_tv() {
                self.status_message = "Team Spaces denied in TV Kiosk mode (inv-18b).".to_owned();
                return;
            }
            let arg = raw
                .strip_prefix("/spaces")
                .or_else(|| raw.strip_prefix("/space"))
                .unwrap_or("")
                .trim();
            self.handle_spaces_slash_input(arg);
            return;
        }
        if raw == "/init" || raw.starts_with("/init ") {
            if self.shell.is_kiosk_tv() {
                self.status_message = "TV Kiosk is read-only.".to_owned();
                return;
            }
            if self.shell.daemon_state_dir().is_none() {
                self.status_message = "Offline: connect with --state-dir to run /init.".to_owned();
                return;
            }
            let extra = raw.strip_prefix("/init").unwrap_or("").trim();
            let prompt = build_desktop_init_agents_md_prompt(extra);
            self.chat_composer_model.set_streaming(true);
            if self.oc.active_session_id.is_none() {
                self.oc_create_and_send_prompt(prompt, false);
            } else {
                self.oc_send_prompt(prompt, false);
            }
            return;
        }
        if raw == "/viewport" || raw.starts_with("/viewport ") {
            if self.shell.is_kiosk_tv() {
                self.status_message =
                    "Browser viewport takeover denied in TV Kiosk mode (inv-19b).".to_owned();
                return;
            }
            let arg = raw.strip_prefix("/viewport").unwrap_or("").trim();
            self.handle_viewport_slash_input(arg);
            return;
        }
        if !has_chips && !raw.is_empty() && !self.shell.is_kiosk_tv() {
            match raw.as_str() {
                "/models" => {
                    self.open_settings_section(SettingsSection::OpenCode);
                    self.oc_select_settings_page(
                        crate::opencode_desk::OpenCodeSettingsPage::Models,
                    );
                    return;
                }
                "/agent" => {
                    self.oc_cycle_agent_mode();
                    return;
                }
                "/themes" => {
                    self.open_settings_section(SettingsSection::Appearance);
                    return;
                }
                "/sessions" => {
                    self.sidebar_collapsed = false;
                    let _ = self.focus_input(crate::gpui_app::InputTarget::OcSessionSearch);
                    return;
                }
                "/pins" => {
                    if let Some(sid) = self.oc.active_session_id.clone() {
                        self.oc_toggle_pin(sid);
                    } else {
                        self.status_message =
                            format!("Pinned sessions: {}.", self.oc.pinned_ids.len());
                    }
                    return;
                }
                "/diff" => {
                    self.set_drawer_view(
                        srx_kit::ToolId::Review,
                        Some(crate::gpui_app::ReviewSubTab::Diff),
                    );
                    self.inspector_open = true;
                    let _ = self.load_active_session_diff();
                    return;
                }
                "/review" => {
                    self.toggle_inspector(Some(srx_kit::ToolId::Review));
                    if self.inspector_open {
                        let _ = self.load_active_session_diff();
                    }
                    return;
                }
                "/machines" => {
                    self.open_settings_section(SettingsSection::OpenCode);
                    self.oc_select_settings_page(
                        crate::opencode_desk::OpenCodeSettingsPage::Servers,
                    );
                    return;
                }
                "/pair" => {
                    self.oc_create_pair_qr();
                    return;
                }
                "/voice" => {
                    self.open_settings_section(SettingsSection::OpenCode);
                    self.oc_select_settings_page(
                        crate::opencode_desk::OpenCodeSettingsPage::Notifications,
                    );
                    return;
                }
                "/settings" => {
                    self.open_settings_section(SettingsSection::OpenCode);
                    return;
                }
                "/auth" => {
                    self.open_settings_section(SettingsSection::OpenCode);
                    self.oc_select_settings_page(
                        crate::opencode_desk::OpenCodeSettingsPage::Secrets,
                    );
                    return;
                }
                _ => {}
            }
            if let Some(m) = raw.strip_prefix("/models ").map(str::trim)
                && !m.is_empty()
            {
                let _ = self.oc_select_model(m.to_owned());
                return;
            }
            if let Some(m) = raw.strip_prefix("/agent ").map(str::trim)
                && !m.is_empty()
            {
                let _ = self.oc_set_agent_mode(m);
                return;
            }
        }
        if self.shell.daemon_state_dir().is_some() && !raw.is_empty() {
            if has_chips {
                self.chat_composer_model.set_streaming(true);
                if self.oc.active_session_id.is_none() {
                    self.oc_create_and_send_prompt(raw, false);
                } else {
                    self.oc_send_prompt(raw, false);
                }
                return;
            }
            match raw.as_str() {
                "/new" => {
                    self.oc_create_session();
                    return;
                }
                "/compact" => {
                    self.oc_compact();
                    return;
                }
                "/fork" => {
                    self.oc_fork_session();
                    return;
                }
                "/undo" => {
                    self.oc_revert(srx_proto::RevertPhaseDto::Undo);
                    return;
                }
                "/redo" => {
                    self.oc_revert(srx_proto::RevertPhaseDto::Redo);
                    return;
                }
                "/stage-revert" => {
                    self.oc_revert(srx_proto::RevertPhaseDto::Stage);
                    return;
                }
                "/clear-revert" => {
                    self.oc_revert(srx_proto::RevertPhaseDto::Clear);
                    return;
                }
                "/commit-revert" => {
                    self.oc_revert(srx_proto::RevertPhaseDto::Commit);
                    return;
                }
                "/export" => {
                    self.oc_export_session();
                    return;
                }
                "/pin" => {
                    if let Some(sid) = self.oc.active_session_id.clone() {
                        self.oc_toggle_pin(sid);
                        return;
                    }
                }
                "/unarchive" | "/restore" => {
                    if let Some(sid) = self.oc.active_session_id.clone() {
                        self.oc_unarchive_session(sid);
                        return;
                    }
                }
                "/archive" => {
                    self.oc_archive_session();
                    return;
                }
                "/interrupt" => {
                    self.oc_interrupt();
                    return;
                }
                _ => {}
            }
            if let Some(sid) = raw
                .strip_prefix("/unarchive ")
                .or_else(|| raw.strip_prefix("/restore "))
                .map(str::trim)
                && !sid.is_empty()
            {
                self.oc_unarchive_session(sid.to_owned());
                return;
            }
            if let Some(raw_id) = raw.strip_prefix("/cancel-inbox ").map(str::trim)
                && let Ok(inbox_id) = raw_id.parse::<i64>()
            {
                self.oc_cancel_inbox(inbox_id);
                return;
            }
            if let Some(t) = raw.strip_prefix("/rename ").map(str::trim)
                && !t.is_empty()
            {
                let _ = self.oc_rename_session(t.to_owned());
                return;
            }
            if let Some(repo) = raw.strip_prefix("/move ").map(str::trim)
                && !repo.is_empty()
            {
                let _ = self.oc_move_session(repo.to_owned());
                return;
            }
            if let Some(rest) = raw.strip_prefix("/machines ").map(str::trim) {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                match parts.as_slice() {
                    ["add", label, transport, host] => {
                        let _ = self.oc_manage_machine(
                            "add",
                            (*label).to_owned(),
                            (*transport).to_owned(),
                            (*host).to_owned(),
                        );
                        return;
                    }
                    ["remove", label] => {
                        let _ = self.oc_manage_machine(
                            "remove",
                            (*label).to_owned(),
                            String::new(),
                            String::new(),
                        );
                        return;
                    }
                    _ => {}
                }
            }
            if let Some(rest) = raw.strip_prefix("/auth ").map(str::trim) {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                match parts.as_slice() {
                    ["login", provider, label, kref] => {
                        let _ = self.oc_auth_provider(
                            "login",
                            (*provider).to_owned(),
                            (*label).to_owned(),
                            Some((*kref).to_owned()),
                        );
                        return;
                    }
                    ["switch", provider, label] => {
                        let _ = self.oc_auth_provider(
                            "switch",
                            (*provider).to_owned(),
                            (*label).to_owned(),
                            None,
                        );
                        return;
                    }
                    ["logout", provider, label] => {
                        let _ = self.oc_auth_provider(
                            "logout",
                            (*provider).to_owned(),
                            (*label).to_owned(),
                            None,
                        );
                        return;
                    }
                    _ => {}
                }
            }
            if let Some(t) = raw.strip_prefix("/voice ").map(str::trim)
                && !t.is_empty()
            {
                let _ = self.oc_voice_check(t.to_owned());
                return;
            }
            if let Some(q) = raw.strip_prefix("/btw ").map(str::trim)
                && !q.is_empty()
            {
                if self.oc.active_session_id.is_none() {
                    self.oc_create_and_send_prompt(q.to_owned(), true);
                } else {
                    self.oc_send_prompt(q.to_owned(), true);
                }
                return;
            }
            if !raw.starts_with('/') {
                self.chat_composer_model.set_streaming(true);
                if self.oc.active_session_id.is_none() {
                    self.oc_create_and_send_prompt(raw, false);
                } else {
                    self.oc_send_prompt(raw, false);
                }
                return;
            }
        } else if (raw == "/undo" || raw == "/redo") && !self.oc.can_mutate_active_session(None) {
            let phase = if raw == "/undo" {
                srx_proto::RevertPhaseDto::Undo
            } else {
                srx_proto::RevertPhaseDto::Redo
            };
            self.oc_revert(phase);
            return;
        }
        self.status_message = local_status;
    }

    /// Selects a validated OpenCode model identifier with TV Kiosk guard.
    pub fn oc_select_model(&mut self, model_id: String) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let Some(clean) = self.oc.select_model(&model_id) else {
            self.status_message = "Model refused: invalid identifier.".to_owned();
            return false;
        };
        self.status_message = format!("Active model: {clean}.");
        true
    }

    /// Submits the inline custom model draft (`provider/model-id`) with TV Kiosk guard.
    pub fn oc_submit_model_add(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let draft = self.oc.model_add_draft.clone();
        let ok = self.oc_select_model(draft);
        if ok {
            self.oc.model_add_draft.clear();
            if self.active_input == crate::gpui_app::InputTarget::OcModelAdd {
                self.active_input = crate::gpui_app::InputTarget::None;
            }
        }
        ok
    }

    /// Toggles favorite status for a validated OpenCode model identifier with TV Kiosk guard.
    pub fn oc_toggle_favorite_model(&mut self, model_id: String) -> Option<bool> {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return None;
        }
        let res = self.oc.toggle_favorite_model(&model_id);
        match res {
            Some(true) => self.status_message = format!("Pinned favorite model: {model_id}."),
            Some(false) => self.status_message = format!("Removed favorite model: {model_id}."),
            None => self.status_message = "Favorite update refused.".to_owned(),
        }
        res
    }

    /// Sets OpenCode agent mode (`Build`, `Orchestrator`, `Plan`, `General`, `Explore`) with TV Kiosk guard.
    pub fn oc_set_agent_mode(&mut self, mode: &str) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let canonical = match mode.trim().to_ascii_lowercase().as_str() {
            "build" => "Build",
            "orchestrator" | "orch" => "Orchestrator",
            "plan" => "Plan",
            "general" => "General",
            "explore" => "Explore",
            _ => {
                self.status_message =
                    "Agent mode refused: use Build, Orchestrator, Plan, General, or Explore."
                        .to_owned();
                return false;
            }
        };
        self.oc.agent_mode = canonical.to_owned();
        self.oc.chat_composer.active_mode = match canonical {
            "Plan" => srx_kit::ChatMode::Plan,
            "Orchestrator" => srx_kit::ChatMode::Orchestrator,
            _ if matches!(
                self.oc.chat_composer.active_mode,
                srx_kit::ChatMode::Plan | srx_kit::ChatMode::Orchestrator
            ) =>
            {
                srx_kit::ChatMode::Agent
            }
            _ => self.oc.chat_composer.active_mode,
        };
        self.oc_persist_opencode_settings();
        self.status_message = format!("OpenCode agent mode: {canonical}.");
        true
    }

    /// Selects a composer mode from the dropdown (`Build`, `Orchestrator`, `Plan`, `Fast`, `General`, `Explore`).
    pub fn select_composer_mode(&mut self, mode: &str) -> bool {
        self.mode_picker_open = false;
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        if mode.trim().eq_ignore_ascii_case("fast") {
            let ok = self.oc_set_agent_mode("Build");
            if ok {
                self.oc.chat_composer.active_mode = srx_kit::ChatMode::Fast;
                self.status_message = "Chat mode: Fast (Build).".to_owned();
            }
            return ok;
        }
        let ok = self.oc_set_agent_mode(mode);
        if ok
            && !matches!(
                mode.trim().to_ascii_lowercase().as_str(),
                "plan" | "orchestrator" | "orch"
            )
        {
            self.oc.chat_composer.active_mode = srx_kit::ChatMode::Agent;
        }
        ok
    }

    /// Toggles the composer and OpenCode agent mode between `Build` and `Plan`.
    pub fn toggle_composer_build_plan_mode(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        if self.oc.agent_mode.eq_ignore_ascii_case("Plan")
            || self.oc.chat_composer.active_mode == srx_kit::ChatMode::Plan
        {
            let _ = self.oc_set_agent_mode("Build");
            self.oc.chat_composer.active_mode = srx_kit::ChatMode::Agent;
        } else {
            let _ = self.oc_set_agent_mode("Plan");
            self.oc.chat_composer.active_mode = srx_kit::ChatMode::Plan;
        }
        true
    }

    /// Cycles composer mode (`Agent -> Plan -> Orchestrator -> Fast -> Agent`) and syncs `oc.agent_mode`.
    pub fn cycle_composer_chat_mode_synced(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        match self.oc.cycle_chat_mode() {
            srx_kit::ChatMode::Plan => {
                let _ = self.oc_set_agent_mode("Plan");
            }
            srx_kit::ChatMode::Orchestrator => {
                let _ = self.oc_set_agent_mode("Orchestrator");
            }
            srx_kit::ChatMode::Agent => {
                let _ = self.oc_set_agent_mode("Build");
            }
            srx_kit::ChatMode::Fast => {
                let _ = self.oc_set_agent_mode("Build");
                self.oc.chat_composer.active_mode = srx_kit::ChatMode::Fast;
                self.status_message = "Chat mode: Fast (Build).".to_owned();
            }
        }
    }

    /// Cancels the active streaming chat turn, seals the Markdown timeline, and interrupts `srxd`.
    pub fn cancel_active_chat_turn_live(&mut self) {
        self.chat_composer_model.set_streaming(false);
        self.chat_timeline.seal_turn();
        if self.shell.daemon_state_dir().is_some() {
            self.oc_interrupt();
        }
    }

    fn sync_pins_to_daemon(&mut self, ids: Vec<String>) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let res = client.sync_pins(&srx_proto::PinSyncReq {
                    action: srx_proto::PinSyncAction::Replace,
                    session_ids: ids,
                });
                Box::new(move |view| match res {
                    Ok(resp) => view.oc.pinned_ids = resp.pinned_ids,
                    Err(e) => view.status_message = format!("Pin sync failed: {e}"),
                })
            });
        }
        #[cfg(not(unix))]
        let _ = ids;
    }

    /// Toggles pin state for `session_id` locally and syncs the updated order to `srxd` when connected.
    pub fn oc_toggle_pin(&mut self, session_id: String) -> Vec<String> {
        if self.shell.is_kiosk_tv() {
            return self.oc.pinned_ids.clone();
        }
        let updated = self.oc.toggle_pin_local(&session_id);
        self.sync_pins_to_daemon(updated.clone());
        updated
    }

    /// Moves a pinned session one position earlier and syncs the updated order to `srxd` when connected.
    pub fn oc_move_pin_up(&mut self, session_id: String) -> Vec<String> {
        if self.shell.is_kiosk_tv() {
            return self.oc.pinned_ids.clone();
        }
        let updated = self.oc.move_pin_up(&session_id);
        self.sync_pins_to_daemon(updated.clone());
        updated
    }

    /// Moves a pinned session one position later and syncs the updated order to `srxd` when connected.
    pub fn oc_move_pin_down(&mut self, session_id: String) -> Vec<String> {
        if self.shell.is_kiosk_tv() {
            return self.oc.pinned_ids.clone();
        }
        let updated = self.oc.move_pin_down(&session_id);
        self.sync_pins_to_daemon(updated.clone());
        updated
    }

    /// Cancels a pending `session_inbox` entry locally and syncs to `srxd` when connected.
    pub fn oc_cancel_inbox(&mut self, inbox_id: i64) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let mut session_id = self.oc.active_session_id.clone();
        let mut found = false;
        for item in &mut self.oc.inbox {
            if item.inbox_id == inbox_id && !item.consumed {
                item.consumed = true;
                if !item.session_id.is_empty() {
                    session_id = Some(item.session_id.clone());
                }
                found = true;
            }
        }
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (self.shell.daemon_state_dir(), session_id) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .cancel_chat_inbox(&srx_proto::ChatInboxCancelReq {
                        session_id: sid.clone(),
                        inbox_id,
                    })
                    .map(|cancelled| {
                        let detail = client.get_chat_session(&sid).ok();
                        (cancelled, detail)
                    });
                Box::new(move |view| match result {
                    Ok((cancelled, detail)) => {
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        view.status_message = if cancelled {
                            format!("Cancelled inbox #{inbox_id}.")
                        } else {
                            format!("Inbox #{inbox_id} already consumed.")
                        };
                    }
                    Err(e) => view.status_message = format!("Inbox cancel failed: {e}"),
                })
            });
            return found;
        }
        self.status_message = if found {
            format!("Cancelled inbox #{inbox_id}.")
        } else {
            format!("Inbox #{inbox_id} not found.")
        };
        found
    }

    /// Executes an undo/redo revert on the active OpenCode session, respecting the stale-mutation lock.
    pub fn oc_revert(&mut self, phase: srx_proto::RevertPhaseDto) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        if !self.oc.can_mutate_active_session(None) {
            self.status_message =
                "Session switch refresh in progress; retry once synced.".to_owned();
            return;
        }
        match phase {
            srx_proto::RevertPhaseDto::Stage => self.oc.revert_staged = true,
            srx_proto::RevertPhaseDto::Clear | srx_proto::RevertPhaseDto::Commit => {
                self.oc.revert_staged = false;
            }
            srx_proto::RevertPhaseDto::Undo | srx_proto::RevertPhaseDto::Redo => {}
        }
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .revert_chat(&srx_proto::ChatRevertReq {
                        session_id: sid.clone(),
                        phase,
                        target_node_id: None,
                        expected_worktree_digest: None,
                    })
                    .map(|resp| {
                        let detail = client.get_chat_session(&sid).ok();
                        (resp, detail)
                    });
                Box::new(move |view| match result {
                    Ok((resp, detail)) => {
                        match phase {
                            srx_proto::RevertPhaseDto::Stage => view.oc.revert_staged = true,
                            srx_proto::RevertPhaseDto::Clear
                            | srx_proto::RevertPhaseDto::Commit => {
                                view.oc.revert_staged = false;
                            }
                            srx_proto::RevertPhaseDto::Undo | srx_proto::RevertPhaseDto::Redo => {}
                        }
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                            view.chat_timeline.clear();
                            view.chat_turn_streamed_delta = false;
                        }
                        view.status_message = format!(
                            "Revert {} {}: {} turns.",
                            resp.phase, resp.status, resp.affected_turns
                        );
                        let saved_status = view.status_message.clone();
                        let _ = view.load_active_session_diff();
                        view.status_message = saved_status;
                    }
                    Err(e) => view.status_message = format!("Revert failed: {e}"),
                })
            });
            return;
        }
        self.status_message = match phase {
            srx_proto::RevertPhaseDto::Stage => "Shadow-Git revert staged.".to_owned(),
            srx_proto::RevertPhaseDto::Clear => "Staged revert cleared.".to_owned(),
            _ => "Offline: select a live session to revert.".to_owned(),
        };
    }

    fn oc_create_and_send_prompt(&mut self, prompt: String, btw: bool) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            if let Some(msg) = chat_prompt_oversize_message(&prompt) {
                self.chat_composer_model.set_streaming(false);
                self.restore_prompt_to_composer(prompt, btw);
                self.status_message = msg;
                return;
            }
            let keep = prompt.clone();
            let delivery = self.oc.delivery_mode;
            let agent_mode = self.oc.agent_mode.clone();
            let model_id = self.selected_chat_model_id();
            let show_archived = self.oc.show_archived;
            let repo_id = Self::canonical_desktop_repo_id(self.workspace.root.as_deref());
            let worktree_id = self.selected_worktree.clone();
            if !btw {
                self.chat_timeline.clear();
                self.chat_turn_streamed_delta = false;
            }
            let _ = self.dispatch_bg_chat_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let created = match client.create_chat_session(&srx_proto::ChatSessionCreateReq {
                    agent_mode: Some(agent_mode.clone()),
                    repo_id,
                    worktree_id,
                    ..srx_proto::ChatSessionCreateReq::default()
                }) {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = format!("session create failed: {e}");
                        let keep = keep.clone();
                        return Box::new(move |view| {
                            view.chat_composer_model.set_streaming(false);
                            view.keep_failed_prompt(None, keep, btw, &msg);
                        });
                    }
                };
                let sid = created.session_id;
                let prompt_res = client.send_chat_prompt(&srx_proto::ChatPromptReq {
                    session_id: sid.clone(),
                    prompt,
                    delivery,
                    agent_mode,
                    model_id,
                    attachments: Vec::new(),
                    btw,
                });
                let result = prompt_res.map(|resp| {
                    let nodes = if btw {
                        None
                    } else {
                        client.get_chat_session(&sid).ok().map(|d| d.nodes)
                    };
                    let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                    (resp.assistant_text, nodes, sessions)
                });
                Box::new(move |view| {
                    view.chat_composer_model.set_streaming(false);
                    // Adopt the newly created chat into the view only when the user has not
                    // moved to a different chat while it was created. Otherwise this late turn
                    // must not drag them back or overwrite the chat now on screen.
                    let adopt = view.oc.active_session_id.is_none()
                        || view.oc.active_session_id.as_deref() == Some(sid.as_str());
                    if adopt {
                        view.oc.active_session_id = Some(sid.clone());
                        view.oc.nodes.clear();
                        view.oc.inbox.clear();
                    }
                    match result {
                        Ok((assistant_text, nodes, sessions)) => {
                            if btw {
                                view.oc.btw_answer = Some(assistant_text);
                            } else if adopt {
                                view.finish_chat_turn_timeline(&assistant_text);
                                if let Some(n) = nodes {
                                    view.oc.nodes = n;
                                }
                            }
                            if let Some(s) = sessions {
                                view.oc.sessions = s;
                                view.persist_session_headers_best_effort();
                            }
                            if btw {
                                view.status_message = "Updated read-only /btw sidecar.".to_owned();
                            } else if adopt {
                                view.status_message = format!("Sent prompt to {sid}.");
                                let saved_status = view.status_message.clone();
                                let _ = view.load_active_session_diff();
                                view.status_message = saved_status;
                            }
                        }
                        Err(e) => {
                            if !btw && crate::daemon::is_transport_disconnect(&e) {
                                // Connection lost after the request reached srxd (unknown) = treat
                                // as accepted. The turn may have run, so do not return the text to
                                // the composer. It stays reachable through last_submitted_prompt;
                                // the StreamReset banner tells the user to reload, not resend.
                                view.chat_turn_streamed_delta = false;
                                view.apply_prompt_send_error(btw, &e);
                            } else {
                                // Error before srxd accepted the prompt (connect refused, session
                                // create failure, BadRequest, or a read-only /btw query) = safe to
                                // return the text to the composer.
                                view.keep_failed_prompt(Some(&sid), keep, btw, &e.to_string());
                            }
                        }
                    }
                })
            });
            return;
        }
        self.restore_prompt_to_composer(prompt, btw);
        self.status_message = "Offline: connect with --state-dir to send prompts.".to_owned();
    }

    /// Switches active OpenCode session using the 4-entry LRU cache and engages the stale-mutation lock.
    ///
    /// Returns `true` when cached detail nodes were immediately available.
    pub fn oc_switch_session(&mut self, session_id: String) -> bool {
        let hit = self.oc.begin_session_switch(&session_id);
        if self.oc.chat_composer.input.trim().is_empty()
            && let Some(text) = self.oc.pending_prompt_drafts.remove(&session_id)
        {
            self.put_prompt_in_composer(text);
        }
        self.chat_timeline.clear();
        self.chat_turn_streamed_delta = false;
        self.status_message = if hit {
            format!("Switched to cached session {session_id} (refreshing)...")
        } else {
            format!("Loading session {session_id}...")
        };
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let sid = session_id;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.get_chat_session(&sid);
                Box::new(move |view| match result {
                    Ok(detail) => {
                        let rev = format!("rev-{}", detail.session.updated_ns);
                        let applied =
                            view.oc
                                .complete_session_refresh(&sid, rev, detail.nodes, None);
                        if applied {
                            view.oc.inbox = detail.inbox;
                            view.chat_timeline.clear();
                            view.chat_turn_streamed_delta = false;
                            view.status_message = format!("Synced session {sid}.");
                            let saved_status = view.status_message.clone();
                            let _ = view.load_active_session_diff();
                            view.status_message = saved_status;
                        }
                    }
                    Err(e) => {
                        view.status_message = format!("Session load failed: {e}");
                    }
                })
            });
        }
        hit
    }

    /// Reports a failed prompt send. A lost daemon connection reuses the subscriber's
    /// `StreamReset` banner and recovery label, so one coherent message appears instead of a
    /// second "Prompt failed" line; any other error keeps the plain text.
    fn apply_prompt_send_error(&mut self, btw: bool, e: &srx_kit::SurfaceError) {
        if !btw && crate::daemon::is_transport_disconnect(e) {
            self.last_chat_error = Some(crate::gpui::composer::ChatTurnErrorBanner {
                code: srx_proto::ChatErrorCode::StreamReset,
                message: crate::daemon::CHAT_STREAM_RESET_MESSAGE.to_owned(),
                turn_id: None,
                allow_local_secret_override: false,
            });
            self.status_message = format!(
                "{}: {}",
                srx_proto::ChatErrorCode::StreamReset.recovery_label(),
                crate::daemon::CHAT_STREAM_RESET_MESSAGE
            );
        } else {
            self.status_message = format!("Prompt failed: {e}");
        }
    }

    pub(crate) fn oc_send_prompt(&mut self, prompt: String, btw: bool) {
        if !btw && !self.oc.can_mutate_active_session(None) {
            self.restore_prompt_to_composer(prompt, btw);
            self.status_message =
                "Session switch refresh in progress; retry once synced (message kept in the composer)."
                    .to_owned();
            return;
        }
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            if let Some(msg) = chat_prompt_oversize_message(&prompt) {
                self.chat_composer_model.set_streaming(false);
                self.restore_prompt_to_composer(prompt, btw);
                self.status_message = msg;
                return;
            }
            let keep = prompt.clone();
            let delivery = self.oc.delivery_mode;
            let agent_mode = self.oc.agent_mode.clone();
            let model_id = self.selected_chat_model_id();
            let show_archived = self.oc.show_archived;
            if !btw {
                self.chat_timeline.clear();
                self.chat_turn_streamed_delta = false;
            }
            // Wake a parked chat subscriber so it reconnects after a long outage (a no-op when it
            // is already live).
            if let Some(driver) = self.chat_backend_driver.as_ref() {
                driver.notify_resubscribe();
            }
            let _ = self.dispatch_bg_chat_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .send_chat_prompt(&srx_proto::ChatPromptReq {
                        session_id: sid.clone(),
                        prompt,
                        delivery,
                        agent_mode,
                        model_id,
                        attachments: Vec::new(),
                        btw,
                    })
                    .map(|resp| {
                        let nodes = if btw {
                            None
                        } else {
                            client.get_chat_session(&sid).ok().map(|d| d.nodes)
                        };
                        let sessions = if btw {
                            None
                        } else {
                            client.list_chat_sessions_with_archived(show_archived).ok()
                        };
                        (resp.assistant_text, nodes, sessions)
                    });
                Box::new(move |view| {
                    view.chat_composer_model.set_streaming(false);
                    match result {
                        Ok((assistant_text, nodes, sessions)) => {
                            if btw {
                                view.oc.btw_answer = Some(assistant_text);
                                view.status_message = "Updated read-only /btw sidecar.".to_owned();
                            } else {
                                // Apply the finished turn to the chat view only while its own
                                // session is still open. If the user switched chats mid-turn,
                                // this late result must not overwrite the chat now on screen.
                                let active_here =
                                    view.oc.active_session_id.as_deref() == Some(sid.as_str());
                                if active_here {
                                    view.finish_chat_turn_timeline(&assistant_text);
                                    if let Some(n) = nodes {
                                        view.oc.nodes = n;
                                    }
                                    view.status_message = format!("Sent prompt to {sid}.");
                                    let saved_status = view.status_message.clone();
                                    let _ = view.load_active_session_diff();
                                    view.status_message = saved_status;
                                }
                                if let Some(s) = sessions {
                                    view.oc.sessions = s;
                                    view.persist_session_headers_best_effort();
                                }
                            }
                        }
                        Err(e) => {
                            if !btw && crate::daemon::is_transport_disconnect(&e) {
                                // Connection lost after the request reached srxd (unknown) = treat
                                // as accepted. The turn may have run, so do not return the text to
                                // the composer. It stays reachable through last_submitted_prompt;
                                // the StreamReset banner tells the user to reload, not resend.
                                view.chat_turn_streamed_delta = false;
                                view.apply_prompt_send_error(btw, &e);
                            } else {
                                // Error before srxd accepted the prompt (connect refused, session
                                // create failure, BadRequest, or a read-only /btw query) = safe to
                                // return the text to the composer.
                                view.keep_failed_prompt(Some(&sid), keep, btw, &e.to_string());
                            }
                        }
                    }
                })
            });
            return;
        }
        self.restore_prompt_to_composer(prompt, btw);
        self.status_message = "Offline: connect with --state-dir to send prompts.".to_owned();
    }

    pub(crate) fn oc_interrupt(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.interrupt_chat(&sid);
                Box::new(move |view| match result {
                    Ok(()) => view.status_message = format!("Interrupted session {sid}."),
                    Err(e) => view.status_message = format!("Interrupt failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to interrupt.".to_owned();
    }

    /// Adds or removes a validated remote machine (`ssh` / `wsl` / `iroh`) with TV Kiosk guard.
    pub fn oc_manage_machine(
        &mut self,
        action: &str,
        label: String,
        transport: String,
        host: String,
    ) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let act = action.trim().to_ascii_lowercase();
        let (clean_label, clean_transport, clean_host) = match act.as_str() {
            "add" => {
                let Some(spec) = crate::opencode_desk::OpenCodeDeskState::validate_machine_spec(
                    &label, &transport, &host,
                ) else {
                    self.status_message =
                        "Machine refused: invalid label, transport, or host.".to_owned();
                    return false;
                };
                if let Some(existing) = self.oc.machines.iter_mut().find(|m| m.label == spec.0) {
                    existing.transport = spec.1.clone();
                    existing.host = spec.2.clone();
                } else {
                    self.oc.machines.push(srx_proto::MachineRecord {
                        machine_id: format!("local-{}", spec.0),
                        label: spec.0.clone(),
                        transport: spec.1.clone(),
                        host: spec.2.clone(),
                        user: None,
                        verified: false,
                    });
                }
                self.status_message = format!("Added machine {} ({}).", spec.0, spec.1);
                spec
            }
            "remove" => {
                let trimmed = label.trim();
                if trimmed.is_empty()
                    || trimmed
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                {
                    self.status_message = "Machine remove refused: invalid label.".to_owned();
                    return false;
                }
                self.oc.machines.retain(|m| m.label != trimmed);
                self.status_message = format!("Removed machine {trimmed}.");
                (trimmed.to_owned(), String::new(), String::new())
            }
            _ => {
                self.status_message = "Machine refused: action must be add or remove.".to_owned();
                return false;
            }
        };
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.manage_machine(&srx_proto::MachineManageReq {
                    action: act,
                    machine_id: None,
                    label: clean_label,
                    transport: clean_transport,
                    host: clean_host,
                    user: None,
                });
                Box::new(move |view| match result {
                    Ok(list) => view.oc.machines = list,
                    Err(e) => view.status_message = format!("Machine update failed: {e}"),
                })
            });
        }
        true
    }

    /// Submits the inline `Add Machine` draft (`<label> <ssh|wsl|relay|iroh> <host>`).
    pub fn oc_submit_machine_add(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let Some((label, transport, host)) =
            crate::opencode_desk::OpenCodeDeskState::parse_machine_add_draft(
                &self.oc.machine_add_draft,
            )
        else {
            self.status_message =
                "Machine add format: <label> <ssh|wsl|relay|iroh> <host>.".to_owned();
            return false;
        };
        let ok = self.oc_manage_machine("add", label, transport, host);
        if ok {
            self.oc.machine_add_draft.clear();
            if self.active_input == crate::gpui_app::InputTarget::OcMachineAdd {
                self.active_input = crate::gpui_app::InputTarget::None;
            }
        }
        ok
    }

    /// Submits the inline `Add Keychain Ref` draft (`<provider> <label> <keychain://...>`).
    pub fn oc_submit_auth_add(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let Some((provider, label, kref)) =
            crate::opencode_desk::OpenCodeDeskState::parse_auth_add_draft(&self.oc.auth_add_draft)
        else {
            self.status_message =
                "Auth format: <provider> <label> <keychain://...> (raw secrets rejected)."
                    .to_owned();
            return false;
        };
        let ok = self.oc_auth_provider("login", provider, label, Some(kref));
        if ok {
            self.oc.auth_add_draft.clear();
            if self.active_input == crate::gpui_app::InputTarget::OcAuthAdd {
                self.active_input = crate::gpui_app::InputTarget::None;
            }
        }
        ok
    }

    /// Manages OS-keychain provider references (`login`, `switch`, `logout`), rejecting raw secrets.
    pub fn oc_auth_provider(
        &mut self,
        action: &str,
        provider: String,
        label: String,
        keyring_ref: Option<String>,
    ) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let act = action.trim().to_ascii_lowercase();
        let (Some(clean_provider), Some(clean_label)) = (
            crate::opencode_desk::OpenCodeDeskState::sanitize_repo_id(&provider),
            crate::opencode_desk::OpenCodeDeskState::sanitize_repo_id(&label),
        ) else {
            self.status_message = "Auth refused: invalid provider or account label.".to_owned();
            return false;
        };
        let clean_ref = match act.as_str() {
            "login" => {
                let Some(kref) = keyring_ref
                    .as_deref()
                    .and_then(crate::opencode_desk::OpenCodeDeskState::validate_keychain_ref)
                else {
                    self.status_message =
                        "Auth refused: only keychain:// references are allowed (raw secrets rejected)."
                            .to_owned();
                    return false;
                };
                for acct in &mut self.oc.auth_accounts {
                    if acct.provider == clean_provider {
                        acct.status = "inactive".to_owned();
                    }
                }
                if let Some(existing) = self
                    .oc
                    .auth_accounts
                    .iter_mut()
                    .find(|a| a.provider == clean_provider && a.handle_label == clean_label)
                {
                    existing.status = "active".to_owned();
                    existing.auth_kind = "keychain".to_owned();
                } else {
                    self.oc
                        .auth_accounts
                        .push(srx_proto::AuthAccountSummaryDto {
                            account_id: format!("local-{clean_provider}-{clean_label}"),
                            provider: clean_provider.clone(),
                            handle_label: clean_label.clone(),
                            auth_kind: "keychain".to_owned(),
                            status: "active".to_owned(),
                            updated_ns: 0,
                        });
                }
                self.status_message = format!("Saved keychain ref {clean_provider}/{clean_label}.");
                Some(kref)
            }
            "switch" => {
                let found = self
                    .oc
                    .auth_accounts
                    .iter()
                    .any(|a| a.provider == clean_provider && a.handle_label == clean_label);
                if !found && self.shell.daemon_state_dir().is_none() {
                    self.status_message =
                        format!("Auth account {clean_provider}/{clean_label} not found.");
                    return false;
                }
                for acct in &mut self.oc.auth_accounts {
                    if acct.provider == clean_provider {
                        acct.status = if acct.handle_label == clean_label {
                            "active".to_owned()
                        } else {
                            "inactive".to_owned()
                        };
                    }
                }
                self.status_message = format!("Switched auth to {clean_provider}/{clean_label}.");
                None
            }
            "logout" => {
                self.oc
                    .auth_accounts
                    .retain(|a| !(a.provider == clean_provider && a.handle_label == clean_label));
                self.status_message = format!("Removed auth {clean_provider}/{clean_label}.");
                None
            }
            _ => {
                self.status_message =
                    "Auth refused: action must be login, switch, or logout.".to_owned();
                return false;
            }
        };
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.auth_provider(&srx_proto::AuthProviderReq {
                    action: act,
                    provider_id: Some(clean_provider),
                    account_label: Some(clean_label),
                    keyring_ref: clean_ref,
                });
                Box::new(move |view| match result {
                    Ok(resp) => view.oc.auth_accounts = resp.accounts,
                    Err(e) => view.status_message = format!("Auth update failed: {e}"),
                })
            });
        }
        true
    }

    /// Evaluates a voice dictation transcript through the local safety gate and optional `srxd`.
    pub fn oc_voice_check(&mut self, transcript: String) -> bool {
        use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let stripped: String = transcript
            .chars()
            .filter(|&c| !c.is_control() && !srx_policy::is_invisible_format(c))
            .collect();
        let (clean, redacted_changed) = LinearSecretMatcher::new().redact(stripped.trim());
        let clean = clean.trim().to_owned();
        if clean.is_empty() {
            self.status_message = "Voice check refused: empty transcript.".to_owned();
            return false;
        }
        if self.oc.settings.voice_safety_gate {
            let lower = clean.to_ascii_lowercase();
            let dangerous = [
                "rm -rf",
                "git push --force",
                "force-push",
                "sudo ",
                "drop table",
            ]
            .iter()
            .any(|pat| lower.contains(pat));
            if redacted_changed > 0 || dangerous {
                self.oc.voice_status = "blocked (safety gate requires confirmation)".to_owned();
                self.status_message = self.oc.voice_status.clone();
                return false;
            }
        }
        let preview: String = clean.chars().take(80).collect();
        self.oc.voice_status = format!("verified: {preview}");
        self.status_message = format!("Voice check verified: {preview}");
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let session_id = self.oc.active_session_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.voice_session(&srx_proto::VoiceSessionReq {
                    session_id,
                    action: "dictate".to_owned(),
                    transcript_utf8: Some(clean),
                    audio_digest_hex: None,
                    confidence_bps: 9500,
                });
                Box::new(move |view| match result {
                    Ok(resp) => {
                        view.oc.voice_status = match resp.blocked_reason {
                            Some(reason) => format!("blocked ({reason})"),
                            None => resp.status,
                        };
                    }
                    Err(e) => view.status_message = format!("Voice check failed: {e}"),
                })
            });
        }
        true
    }

    pub fn oc_move_session(&mut self, target_repo_id: String) -> bool {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return false;
        }
        let Some(clean_repo) =
            crate::opencode_desk::OpenCodeDeskState::sanitize_repo_id(&target_repo_id)
        else {
            self.status_message = "Move refused: invalid target repository id.".to_owned();
            return false;
        };
        let Some(sid) = self.oc.active_session_id.clone() else {
            self.status_message = "No active session to move.".to_owned();
            return false;
        };
        for s in &mut self.oc.sessions {
            if s.session_id == sid {
                s.repo_id = clean_repo.clone();
            }
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let req_sid = sid.clone();
            let req_repo = clean_repo.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .move_chat_session(&srx_proto::ChatSessionMoveReq {
                        session_id: req_sid.clone(),
                        target_repo_id: req_repo.clone(),
                    })
                    .map(|moved| (moved, client.list_chat_sessions().ok()));
                Box::new(move |view| match result {
                    Ok((moved, sessions)) => {
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message =
                            format!("Moved session {req_sid} to {req_repo} (moved={moved}).");
                    }
                    Err(e) => view.status_message = format!("Move session failed: {e}"),
                })
            });
            return true;
        }
        self.status_message = format!("Moved session {sid} to {clean_repo}.");
        true
    }

    pub(crate) fn oc_fork_session(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let repo_id = Self::canonical_desktop_repo_id(self.workspace.root.as_deref());
            let worktree_id = self
                .oc
                .sessions
                .iter()
                .find(|s| s.session_id == sid)
                .and_then(|s| s.worktree_id.clone())
                .or_else(|| self.selected_worktree.clone());
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .create_chat_session(&srx_proto::ChatSessionCreateReq {
                        parent_session_id: Some(sid.clone()),
                        repo_id,
                        worktree_id,
                        ..srx_proto::ChatSessionCreateReq::default()
                    })
                    .map(|forked| {
                        let fid = forked.session_id;
                        let detail = client.get_chat_session(&fid).ok();
                        let sessions = client.list_chat_sessions().ok();
                        (fid, detail, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((fid, detail, sessions)) => {
                        view.oc.active_session_id = Some(fid.clone());
                        view.chat_timeline.clear();
                        view.chat_turn_streamed_delta = false;
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                            view.persist_session_headers_best_effort();
                        }
                        view.status_message = format!("Forked session {sid} -> {fid}.");
                    }
                    Err(e) => view.status_message = format!("Fork session failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to fork.".to_owned();
    }

    pub fn oc_export_session(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.export_chat_session(&sid);
                Box::new(move |view| match result {
                    Ok(exp) => {
                        if let Ok(json) = serde_json::to_string_pretty(&exp) {
                            view.oc.last_export_json = Some(json);
                        }
                        view.status_message = format!(
                            "Exported sanitized {sid} ({} nodes, sha256={}).",
                            exp.nodes.len(),
                            exp.sha256_hex
                        );
                    }
                    Err(e) => view.status_message = format!("Export failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to export.".to_owned();
    }

    pub fn oc_archive_session(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "TV Kiosk is read-only.".to_owned();
            return;
        }
        if !self.oc.can_mutate_active_session(None) {
            self.status_message =
                "Session switch refresh in progress; retry once synced.".to_owned();
            return;
        }
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .delete_chat_session(&sid)
                    .map(|()| client.list_chat_sessions_with_archived(show_archived).ok());
                Box::new(move |view| match result {
                    Ok(sessions) => {
                        view.oc.active_session_id = None;
                        view.oc.nodes.clear();
                        view.oc.inbox.clear();
                        view.chat_timeline.clear();
                        view.chat_turn_streamed_delta = false;
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                            view.persist_session_headers_best_effort();
                        }
                        view.status_message = format!("Archived session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Archive failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to archive.".to_owned();
    }

    pub fn oc_create_pair_qr(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.create_pair_ticket("ios", 120);
                Box::new(move |view| match result {
                    Ok(pair) => {
                        let uri = format!("sharbh://pair?code={}", pair.ticket_code);
                        view.oc.last_pair_qr_uri = Some(uri.clone());
                        view.open_settings_section(SettingsSection::Pairing);
                        view.status_message = format!("Created mobile pairing QR: {uri}");
                    }
                    Err(e) => view.status_message = format!("Pair QR failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to generate Pair QR.".to_owned();
    }

    /// Validates a workspace-relative file for `/attach` and returns its `@` reference.
    fn attach_reference_for(&self, rel: &str) -> Result<String, String> {
        if !is_confined_composer_rel_path(rel) {
            return Err(
                "Attach path blocked: use a workspace-relative path with no leading slash, drive, or parent segment."
                    .to_owned(),
            );
        }
        if srx_policy::is_sensitive_search_path(rel) {
            return Err(format!(
                "Protected file blocked: the agent does not read {rel}."
            ));
        }
        let Some(root) = self.workspace.root.as_ref() else {
            return Err("No workspace folder is open to attach from.".to_owned());
        };
        let mut cursor = root.clone();
        for comp in std::path::Path::new(rel).components() {
            let std::path::Component::Normal(seg) = comp else {
                return Err(format!("File not found in the workspace: {rel}"));
            };
            cursor.push(seg);
            match std::fs::symlink_metadata(&cursor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err("Symlink attachments are blocked.".to_owned());
                }
                Ok(_) => {}
                Err(_) => return Err(format!("File not found in the workspace: {rel}")),
            }
        }
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.is_file() => Ok(format!("@{rel}")),
            _ => Err(format!("File not found in the workspace: {rel}")),
        }
    }
    /// Removes every `@<mention>` token matching `mention` from `oc.chat_composer.input`.
    pub fn oc_remove_at_mention(&mut self, mention: &str) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let needle = mention.trim().trim_start_matches('@');
        if needle.is_empty() {
            return;
        }
        let kept: Vec<&str> = self
            .oc
            .chat_composer
            .input
            .split_whitespace()
            .filter(|tok| {
                tok.strip_prefix('@')
                    .map(|rest| rest.trim_end_matches([',', '.', ';', ':', ')', ']']) != needle)
                    .unwrap_or(true)
            })
            .collect();
        self.oc.chat_composer.input = kept.join(" ");
    }

    /// Collects the bounded workspace file pool searched for `@` mention matches.
    pub(crate) fn oc_mention_file_pool(&self) -> Vec<String> {
        self.workspace
            .files
            .iter()
            .take(MENTION_FILE_SCAN_CAP)
            .map(|f| f.rel_path.clone())
            .collect()
    }

    /// Returns the open `@` mention list candidates and the selected index, if any.
    ///
    /// Returns `None` when the caret token is not a fresh `@` mention, so an email
    /// address or an `@` in the middle of a word never opens the list.
    pub(crate) fn oc_mention_list(&self) -> Option<(Vec<String>, usize)> {
        let token = self
            .oc
            .chat_composer
            .input
            .rsplit(char::is_whitespace)
            .next()?;
        let query = token.strip_prefix('@')?;
        if self.oc.chat_composer.mention_dismiss.as_deref() == Some(query) {
            return None;
        }
        let files = self.oc_mention_file_pool();
        let candidates = self
            .oc
            .chat_typeahead(&files, &self.tasks_tool.customizations);
        if candidates.is_empty() {
            return None;
        }
        let sel = match &self.oc.chat_composer.mention_sel {
            Some((marked, idx)) if marked == query => (*idx).min(candidates.len() - 1),
            _ => 0,
        };
        Some((candidates, sel))
    }

    /// Inserts the `@` mention candidate at `idx` into the composer and closes the list.
    pub(crate) fn oc_apply_mention(&mut self, idx: usize) {
        let files = self.oc_mention_file_pool();
        let candidates = self
            .oc
            .chat_typeahead(&files, &self.tasks_tool.customizations);
        if let Some(choice) = candidates.get(idx)
            && let Some(at) = self.oc.chat_composer.input.rfind('@')
        {
            let prefix = self.oc.chat_composer.input[..at].to_owned();
            self.oc.chat_composer.input = format!("{prefix}{choice} ");
        }
        self.oc.chat_composer.mention_sel = None;
        self.oc.chat_composer.mention_dismiss = None;
        self.oc.chat_composer.slash_menu_open = false;
        self.oc.chat_composer.mention_menu_open = false;
        let _ = self.focus_input(crate::gpui_app::InputTarget::ChatComposer);
    }

    pub(crate) fn sync_marketplace_async(&mut self) {
        #[cfg(unix)]
        {
            let Some(sd) = self.shell.daemon_state_dir() else {
                self.status_message =
                    "Marketplace: Marketplace browse requires live srxd (--state-dir) or srx hub search."
                        .to_owned();
                return;
            };
            let req = self.shell.subsystems().marketplace.build_search_request();
            let _ = self.dispatch_bg_ipc(move || {
                let bridge = crate::UiDaemonBridge::new(sd);
                let shards = if req.tap.is_none() {
                    match bridge.list_marketplace_shards() {
                        Ok(s) => Some(s),
                        Err(e) => {
                            let msg = format!("Marketplace: {e}");
                            return Box::new(move |view| {
                                view.status_message = msg;
                            });
                        }
                    }
                } else {
                    None
                };
                let resp = bridge.search_marketplace(&req).map_err(|e| format!("{e}"));
                Box::new(move |view| {
                    if let Some(s) = shards {
                        view.shell.subsystems_mut().marketplace.apply_shard_list(&s);
                    }
                    match resp {
                        Ok(r) => {
                            let tap = r.tap.clone();
                            let count = r.rows.len();
                            let ver = r.snapshot_version;
                            let epoch = r.revocation_epoch;
                            view.shell
                                .subsystems_mut()
                                .marketplace
                                .apply_search_response(&r);
                            view.status_message = format!(
                                "Marketplace [{tap}] synced: {count} rows (v{ver}, rev {epoch})."
                            );
                        }
                        Err(err) => {
                            view.status_message = format!("Marketplace: {err}");
                        }
                    }
                })
            });
        }
        #[cfg(not(unix))]
        {
            self.status_message =
                "Marketplace: Marketplace Unix IPC unavailable on this target.".to_owned();
        }
    }

    /// Refreshes verified Hub marketplace shards and search rows from `srxd`.
    pub fn refresh_marketplace(&mut self) {
        self.sync_marketplace_async();
    }

    fn handle_spaces_slash_input(&mut self, arg: &str) {
        let trimmed = arg.trim();
        if trimmed == "help" {
            self.status_message = "Usage: /spaces list [limit] | create <id> <genesis_json> [| <header_json>] | append <id> <node_json> [| <header_json>] | sync <id> [h1,h2] | rotate <id> <node_json> [| <header_json>] | grant <id> <node_json> | remove <id> <node_json> [| <header_json>] | confirm-edit <id> <req_hex32> <digest_hex64> <patch_hex64> [actor]".to_owned();
            return;
        }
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
                            self.status_message = format!(
                                "Team Spaces limit must be 1..={}.",
                                srx_proto::MAX_SPACE_LIST_LIMIT
                            );
                            return;
                        }
                    }
                };
                let _ = self.space_list_async(srx_proto::SpaceListReq { limit });
            }
            "create" => {
                let Some((id_raw, payload_raw)) = rest.split_once(char::is_whitespace) else {
                    self.status_message =
                        "Usage: /spaces create <id> <genesis_json> [| <header_json>]".to_owned();
                    return;
                };
                let space_id = match validate_ui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let (gen_raw, hdr_raw) = split_ui_pipe_json(payload_raw);
                let genesis_node_json = match validate_ui_json_doc(gen_raw, "genesis_node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let epoch_header_json = match hdr_raw
                    .map(|h| validate_ui_json_doc(h, "epoch_header_json"))
                    .transpose()
                {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let _ = self.space_create_async(srx_proto::SpaceCreateReq {
                    space_id,
                    genesis_node_json,
                    epoch_header_json,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "append" | "rotate" | "remove" => {
                let Some((id_raw, payload_raw)) = rest.split_once(char::is_whitespace) else {
                    self.status_message =
                        format!("Usage: /spaces {sub} <id> <node_json> [| <header_json>]");
                    return;
                };
                let space_id = match validate_ui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let (node_raw, hdr_raw) = split_ui_pipe_json(payload_raw);
                let node_json = match validate_ui_json_doc(node_raw, "node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let epoch_header_json = match hdr_raw
                    .map(|h| validate_ui_json_doc(h, "epoch_header_json"))
                    .transpose()
                {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                match sub {
                    "append" => {
                        let _ = self.space_dag_append_async(srx_proto::SpaceDagAppendReq {
                            space_id,
                            node_json,
                            epoch_header_json,
                            actor_role: Some("Operator".to_owned()),
                            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                        });
                    }
                    "rotate" => {
                        let _ = self.space_rotate_epoch_async(srx_proto::SpaceRotateEpochReq {
                            space_id,
                            node_json,
                            epoch_header_json,
                            actor_role: Some("Operator".to_owned()),
                            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                        });
                    }
                    _ => {
                        let _ = self.space_member_remove_async(srx_proto::SpaceMemberRemoveReq {
                            space_id,
                            node_json,
                            epoch_header_json,
                            actor_role: Some("Operator".to_owned()),
                            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                        });
                    }
                }
            }
            "grant" => {
                let Some((id_raw, node_raw)) = rest.split_once(char::is_whitespace) else {
                    self.status_message = "Usage: /spaces grant <id> <node_json>".to_owned();
                    return;
                };
                let space_id = match validate_ui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let node_json = match validate_ui_json_doc(node_raw, "node_json") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let _ = self.space_role_grant_async(srx_proto::SpaceRoleGrantReq {
                    space_id,
                    node_json,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "sync" => {
                let mut it = rest.split_whitespace();
                let Some(id_raw) = it.next() else {
                    self.status_message = "Usage: /spaces sync <id> [h1,h2]".to_owned();
                    return;
                };
                let space_id = match validate_ui_slug(id_raw, "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let mut known_node_hashes_hex = Vec::new();
                if let Some(csv) = it.next() {
                    for tok in csv.split(',').filter(|s| !s.trim().is_empty()) {
                        match validate_ui_hex(tok, 64, "known_hash") {
                            Ok(h) => known_node_hashes_hex.push(h),
                            Err(msg) => {
                                self.status_message = msg;
                                return;
                            }
                        }
                    }
                }
                let _ = self.space_dag_sync_async(srx_proto::SpaceDagSyncReq {
                    space_id,
                    known_node_hashes_hex,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "confirm-edit" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 4 || parts.len() > 5 {
                    self.status_message = "Usage: /spaces confirm-edit <id> <req_hex32> <digest_hex64> <patch_hex64> [actor]".to_owned();
                    return;
                }
                let space_id = match validate_ui_slug(parts[0], "space_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let request_id_hex = match validate_ui_hex(parts[1], 32, "request_id_hex") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let action_digest_hex = match validate_ui_hex(parts[2], 64, "action_digest_hex") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let edited_patch_sha256_hex =
                    match validate_ui_hex(parts[3], 64, "edited_patch_sha256_hex") {
                        Ok(v) => v,
                        Err(msg) => {
                            self.status_message = msg;
                            return;
                        }
                    };
                let actor = parts.get(4).copied().unwrap_or("srx-ui").to_owned();
                if actor.len() > 64 || actor.chars().any(srx_proto::is_invisible_or_control) {
                    self.status_message = "actor must be <=64 clean chars.".to_owned();
                    return;
                }
                let _ = self.space_approval_edit_confirm_async(
                    srx_proto::SpaceApprovalEditConfirmReq {
                        space_id,
                        request_id_hex,
                        action_digest_hex,
                        edited_patch_sha256_hex,
                        actor,
                        actor_role: Some("Operator".to_owned()),
                        surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                    },
                );
            }
            _ => {
                self.status_message = "Usage: /spaces list [limit] | create | append | sync | rotate | grant | remove | confirm-edit".to_owned();
            }
        }
    }

    fn handle_viewport_slash_input(&mut self, arg: &str) {
        let trimmed = arg.trim();
        if trimmed == "help" {
            self.status_message = "Usage: /viewport status | open <id> <url> [w] [h] | pull <id> | input <id> <kind> <payload> | takeover <id> [request|accept] | resume <id> | close <id>".to_owned();
            return;
        }
        if trimmed == "status" || trimmed.is_empty() {
            match &self.browser_tool.active_viewport {
                Some(dto) => {
                    self.status_message = format!(
                        "Viewport '{}' {} {}x{} seq={} tiles={} bytes={} png={}.",
                        dto.session_id,
                        dto.tier.as_cedar_str(),
                        dto.width,
                        dto.height,
                        dto.frame_seq,
                        self.browser_tool.active_viewport_tiles,
                        self.browser_tool.active_viewport_bytes,
                        self.browser_tool.active_viewport_png_bytes
                    );
                }
                None => {
                    self.status_message = "No active viewport session.".to_owned();
                }
            }
            return;
        }
        let (sub, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((s, r)) => (s, r.trim()),
            None => (trimmed, ""),
        };
        match sub {
            "open" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 2 || parts.len() > 4 {
                    self.status_message =
                        "Usage: /viewport open <id> <url> [width] [height]".to_owned();
                    return;
                }
                let session_id = match validate_ui_slug(parts[0], "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let url = parts[1].trim();
                if url.is_empty()
                    || url.len() > 2048
                    || url.chars().any(srx_proto::is_invisible_or_control)
                {
                    self.status_message = "url must be 1..=2048 clean chars.".to_owned();
                    return;
                }
                let width = match parts.get(2) {
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(w) if (1..=4096).contains(&w) => Some(w),
                        _ => {
                            self.status_message = "width must be 1..=4096.".to_owned();
                            return;
                        }
                    },
                    None => None,
                };
                let height = match parts.get(3) {
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(h) if (1..=4096).contains(&h) => Some(h),
                        _ => {
                            self.status_message = "height must be 1..=4096.".to_owned();
                            return;
                        }
                    },
                    None => None,
                };
                let _ = self.viewport_open_async(srx_proto::ViewportSessionOpenReq {
                    session_id,
                    url: url.to_owned(),
                    width,
                    height,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "pull" => {
                let session_id = match validate_ui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let _ = self.viewport_frame_pull_async(srx_proto::ViewportFramePullReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "input" => {
                let Some((id_raw, after_id)) = rest.split_once(char::is_whitespace) else {
                    self.status_message = "Usage: /viewport input <id> <kind> <payload>".to_owned();
                    return;
                };
                let (kind_raw, payload_raw) = match after_id.trim().split_once(char::is_whitespace)
                {
                    Some((k, p)) => (k, p.trim()),
                    None => (after_id.trim(), "{}"),
                };
                let session_id = match validate_ui_slug(id_raw, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let kind = kind_raw.trim().to_ascii_lowercase();
                if !matches!(
                    kind.as_str(),
                    "click" | "move" | "type" | "text" | "key" | "scroll" | "pinch"
                ) {
                    self.status_message =
                        "Viewport input kind must be click, move, type, text, key, scroll, or pinch."
                            .to_owned();
                    return;
                }
                if payload_raw.len() > srx_proto::MAX_VIEWPORT_INPUT_PAYLOAD_BYTES
                    || payload_raw.chars().any(srx_proto::is_invisible_or_control)
                {
                    self.status_message =
                        "Viewport input payload exceeds 4096 bytes or contains invalid characters."
                            .to_owned();
                    return;
                }
                let _ = self.viewport_input_send_async(srx_proto::ViewportInputSendReq {
                    session_id,
                    kind,
                    payload_json: payload_raw.to_owned(),
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "takeover" => {
                let mut it = rest.split_whitespace();
                let Some(id_raw) = it.next() else {
                    self.status_message =
                        "Usage: /viewport takeover <id> [request|accept]".to_owned();
                    return;
                };
                let session_id = match validate_ui_slug(id_raw, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let accept = match it.next() {
                    None | Some("request") => false,
                    Some("accept") => true,
                    Some(_) => {
                        self.status_message = "Takeover mode must be request or accept.".to_owned();
                        return;
                    }
                };
                let _ = self.viewport_takeover_async(srx_proto::ViewportTakeoverReq {
                    session_id,
                    accept,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "resume" => {
                let session_id = match validate_ui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let _ = self.viewport_resume_async(srx_proto::ViewportTakeoverResumeReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            "close" => {
                let session_id = match validate_ui_slug(rest, "session_id") {
                    Ok(v) => v,
                    Err(msg) => {
                        self.status_message = msg;
                        return;
                    }
                };
                let _ = self.viewport_close_async(srx_proto::ViewportSessionCloseReq {
                    session_id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
                });
            }
            _ => {
                self.status_message =
                    "Usage: /viewport status | open | pull | input | takeover | resume | close"
                        .to_owned();
            }
        }
    }
}

fn validate_ui_slug(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!("{label} must be 1..=64 ASCII [a-z0-9_-] bytes."));
    }
    Ok(trimmed.to_owned())
}

fn validate_ui_hex(raw: &str, expected_len: usize, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != expected_len || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly {expected_len} hex chars."));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn split_ui_pipe_json(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(" | ") {
        Some((primary, secondary)) => {
            let sec = secondary.trim();
            (primary.trim(), (!sec.is_empty()).then_some(sec))
        }
        None => (raw.trim(), None),
    }
}

fn validate_ui_json_doc(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty."));
    }
    if trimmed.len() > 65_536 {
        return Err(format!("{label} exceeds 65536 bytes."));
    }
    if trimmed.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("{label} contains control or invisible characters."));
    }
    let _: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("{label} invalid JSON: {e}"))?;
    Ok(trimmed.to_owned())
}

/// Upper bound on workspace files scanned for `@` mention matches (bounds time).
const MENTION_FILE_SCAN_CAP: usize = 4096;

/// Headroom under `INLINE_PAYLOAD_CAP` reserved for the `ChatPromptReq` JSON envelope
/// (session id, mode, model, field names) when checking an outgoing prompt. It mirrors the
/// srx-tui composer send guard, so the desktop never attempts a send the client frame cap
/// would reject.
const CHAT_PROMPT_SEND_RESERVE_BYTES: usize = 2 * 1024;

/// Returns a message when a prompt would push `CMD_CHAT_PROMPT` past `SocketPlane::Client`'s
/// 64 KiB frame cap, so the desktop refuses the send before it fails. `None` means it fits.
/// The length is the JSON-escaped text, because escaping quotes, newlines, and Unicode makes
/// the encoded request larger than the raw text.
fn chat_prompt_oversize_message(prompt: &str) -> Option<String> {
    let escaped_len = serde_json::to_string(prompt)
        .map(|s| s.len())
        .unwrap_or(prompt.len());
    let cap = srx_proto::INLINE_PAYLOAD_CAP;
    let budget = cap.saturating_sub(CHAT_PROMPT_SEND_RESERVE_BYTES);
    if escaped_len > budget {
        Some(format!(
            "prompt too large for the local daemon. The encoded request is {escaped_len} bytes. \
             The local IPC frame limit is {cap} bytes (64 KiB). JSON escaping of quotes, \
             newlines, and Unicode makes the encoded request larger than the text. \
             Shorten the prompt, or split the work into smaller prompts."
        ))
    } else {
        None
    }
}

/// Upper bound on discovered workspace skills under `.agents/skills/`.
const MAX_DISCOVERED_SKILLS: usize = 64;
/// Upper bound on directory entries inspected inside `.agents/skills/`.
const MAX_SKILL_DIR_SCAN: usize = 256;
/// Upper bound on a skill slug length.
const MAX_SKILL_SLUG_BYTES: usize = 64;
/// Upper bound on a single `SKILL.md` file size (`256 KiB`).
const MAX_SKILL_MD_BYTES: u64 = 256 * 1024;

pub(crate) fn is_valid_skill_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SKILL_SLUG_BYTES
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn build_desktop_init_agents_md_prompt(extra_guidance: &str) -> String {
    let mut prompt = "Inspect this repository root, build manifests, directory layout, test and lint commands, and existing docs (AGENTS.md, CLAUDE.md, README.md). Create or update a concise AGENTS.md at the repository root with build, test, lint, and architecture rules for agents.".to_owned();
    let trimmed = extra_guidance.trim();
    if !trimmed.is_empty() {
        prompt.push_str("\nAdditional focus: ");
        prompt.push_str(trimmed);
    }
    prompt
}

pub(crate) struct DesktopCustomCommand {
    #[cfg_attr(not(test), allow(dead_code))]
    pub description: String,
    pub agent: Option<String>,
    pub body: String,
}

fn parse_desktop_command_frontmatter(raw: &str) -> (Option<String>, Option<String>, String) {
    let after_open = if let Some(rest) = raw.strip_prefix("---\n") {
        rest
    } else if let Some(rest) = raw.strip_prefix("---\r\n") {
        rest
    } else {
        return (None, None, raw.trim().to_owned());
    };
    let mut desc: Option<String> = None;
    let mut agent: Option<String> = None;
    let mut offset = 0usize;
    let mut closed = false;
    for chunk in after_open.split_inclusive('\n') {
        let line = chunk.trim_end_matches(['\r', '\n']);
        offset += chunk.len();
        if line.trim() == "---" {
            closed = true;
            break;
        }
        if let Some(val) = line.strip_prefix("description:") {
            let v = val.trim().trim_matches('"').trim_matches('\'').trim();
            if !v.is_empty() {
                desc = Some(v.chars().take(80).collect());
            }
        } else if let Some(val) = line.strip_prefix("agent:") {
            let v = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_ascii_lowercase();
            let norm = match v.as_str() {
                "build" => Some("Build"),
                "plan" => Some("Plan"),
                "general" => Some("General"),
                "explore" => Some("Explore"),
                _ => None,
            };
            if let Some(n) = norm {
                agent = Some(n.to_owned());
            }
        }
    }
    if !closed {
        return (None, None, raw.trim().to_owned());
    }
    (desc, agent, after_open[offset..].trim().to_owned())
}

pub(crate) fn expand_desktop_command_template(template: &str, raw_args: &str) -> String {
    let trimmed = raw_args.trim();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut used_placeholder = false;
    let mut out = String::with_capacity(template.len() + trimmed.len());
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        if let Some(tail) = after.strip_prefix("$ARGUMENTS") {
            out.push_str(trimmed);
            used_placeholder = true;
            rest = tail;
            continue;
        }
        let mut chars = after[1..].chars();
        if let Some(ch) = chars.next()
            && ('1'..='9').contains(&ch)
        {
            let pos = (ch as usize) - ('1' as usize);
            if let Some(tok) = tokens.get(pos) {
                out.push_str(tok);
            }
            used_placeholder = true;
            rest = &after[2..];
            continue;
        }
        out.push('$');
        rest = &after[1..];
    }
    out.push_str(rest);
    if !used_placeholder && !trimmed.is_empty() {
        out.push_str("\n\n");
        out.push_str(trimmed);
    }
    out
}

pub(crate) fn resolve_desktop_workspace_command(
    workspace_root: &std::path::Path,
    slug: &str,
) -> Option<DesktopCustomCommand> {
    const MAX_DESKTOP_CMD_BYTES: u64 = 16 * 1024;
    if !is_valid_skill_slug(slug) || is_reserved_desktop_slash(&format!("/{slug}")) {
        return None;
    }
    let root_meta = std::fs::symlink_metadata(workspace_root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return None;
    }
    let canon_root = std::fs::canonicalize(workspace_root).ok()?;
    for parent_name in [".srx", ".opencode"] {
        let parent = workspace_root.join(parent_name);
        let Ok(p_meta) = std::fs::symlink_metadata(&parent) else {
            continue;
        };
        if p_meta.file_type().is_symlink() || !p_meta.file_type().is_dir() {
            continue;
        }
        let dir = parent.join("commands");
        let Ok(d_meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if d_meta.file_type().is_symlink() || !d_meta.file_type().is_dir() {
            continue;
        }
        let Ok(canon_dir) = std::fs::canonicalize(&dir) else {
            continue;
        };
        if !canon_dir.starts_with(&canon_root) {
            continue;
        }
        let file = canon_dir.join(format!("{slug}.md"));
        let Ok(meta) = std::fs::symlink_metadata(&file) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Ok(canon_file) = std::fs::canonicalize(&file) else {
            continue;
        };
        if !canon_file.starts_with(&canon_dir) {
            continue;
        }
        let Ok(bytes) = srx_sys::read_regular_file_capped(
            &canon_file,
            MAX_DESKTOP_CMD_BYTES,
            "workspace-command",
        ) else {
            continue;
        };
        let raw = String::from_utf8_lossy(&bytes);
        let (desc, agent, body) = parse_desktop_command_frontmatter(&raw);
        if body.is_empty() {
            continue;
        }
        return Some(DesktopCustomCommand {
            description: desc.unwrap_or_else(|| "Workspace command".to_owned()),
            agent,
            body,
        });
    }
    None
}

/// Built-in slash commands that must never be shadowed by workspace skill discovery.
fn is_reserved_desktop_slash(cmd: &str) -> bool {
    matches!(
        cmd,
        "/plan"
            | "/fast"
            | "/agent"
            | "/btw"
            | "/clear"
            | "/new"
            | "/init"
            | "/compact"
            | "/help"
            | "/attach"
            | "/ask"
            | "/design"
            | "/media"
            | "/browser"
            | "/spaces"
            | "/space"
            | "/viewport"
            | "/models"
            | "/themes"
            | "/sessions"
            | "/pins"
            | "/pin"
            | "/diff"
            | "/review"
            | "/machines"
            | "/pair"
            | "/voice"
            | "/settings"
            | "/auth"
            | "/fork"
            | "/undo"
            | "/redo"
            | "/stage-revert"
            | "/clear-revert"
            | "/commit-revert"
            | "/export"
            | "/archive"
            | "/unarchive"
            | "/restore"
            | "/interrupt"
            | "/cancel-inbox"
            | "/rename"
            | "/move"
            | "/terminal"
            | "/plugin"
            | "/plugins"
            | "/schedule"
            | "/usage"
            | "/open"
            | "/goal"
            | "/grill-me"
            | "/teamwork"
            | "/boost"
            | "/learn"
            | "/agents"
    )
}

/// Discovers non-symlink workspace skills under `<root>/.agents/skills/<slug>/SKILL.md`.
pub(crate) fn discover_workspace_skills(root: &std::path::Path) -> Vec<String> {
    let agents_dir = root.join(".agents");
    let Ok(agents_meta) = std::fs::symlink_metadata(&agents_dir) else {
        return Vec::new();
    };
    if agents_meta.file_type().is_symlink() || !agents_meta.is_dir() {
        return Vec::new();
    }
    let skills_dir = agents_dir.join("skills");
    let Ok(skills_meta) = std::fs::symlink_metadata(&skills_dir) else {
        return Vec::new();
    };
    if skills_meta.file_type().is_symlink() || !skills_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&skills_dir) else {
        return Vec::new();
    };
    let mut slugs = Vec::new();
    for entry in entries.take(MAX_SKILL_DIR_SCAN).flatten() {
        if slugs.len() >= MAX_DISCOVERED_SKILLS {
            break;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(slug) = name.to_str() else {
            continue;
        };
        if !is_valid_skill_slug(slug) {
            continue;
        }
        let skill_md = entry.path().join("SKILL.md");
        let Ok(md_meta) = std::fs::symlink_metadata(&skill_md) else {
            continue;
        };
        if md_meta.file_type().is_symlink()
            || !md_meta.is_file()
            || md_meta.len() > MAX_SKILL_MD_BYTES
        {
            continue;
        }
        slugs.push(slug.to_owned());
    }
    slugs.sort();
    slugs
}

fn is_confined_composer_rel_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 4096
        && !trimmed.starts_with(['/', '\\'])
        && !trimmed.contains(':')
        && !trimmed.contains('\\')
        && !trimmed.chars().any(srx_proto::is_invisible_or_control)
        && trimmed
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

#[cfg(test)]
mod adr0034_tests {
    use super::is_confined_composer_rel_path;

    #[test]
    fn adr0034_composer_rel_path_rejects_fillers_and_tag_chars() {
        for bad in [
            "src/\u{3164}lib.rs",
            "src/\u{FFA0}lib.rs",
            "src/\u{202E}lib.rs",
            "src/\u{E0001}lib.rs",
        ] {
            assert!(
                !is_confined_composer_rel_path(bad),
                "expected rejected composer path: {bad:?}"
            );
        }
        assert!(is_confined_composer_rel_path("src/lib.rs"));
    }

    #[test]
    fn desktop_repo_id_and_multi_turn_timeline_fallback_and_dedup() {
        use super::SharbhDesktopView;
        assert_eq!(SharbhDesktopView::canonical_desktop_repo_id(None), None);
        assert_eq!(
            SharbhDesktopView::canonical_desktop_repo_id(Some(std::path::Path::new("/"))),
            None
        );
        let dir = std::env::temp_dir().join(format!("srx-ui-m6-repo-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let expected = std::fs::canonicalize(&dir)
            .ok()
            .and_then(|p| p.to_str().map(ToOwned::to_owned));
        assert_eq!(
            SharbhDesktopView::canonical_desktop_repo_id(Some(&dir)),
            expected
        );
        let _ = std::fs::remove_dir_all(&dir);

        let mut view =
            SharbhDesktopView::new(None, false, srx_icons::theme::ThemeId::SharbhDark, false);
        // Turn 1 non-streamed reply appends and seals.
        view.finish_chat_turn_timeline("First reply");
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(view.chat_timeline.sealed_len(), 1);

        // Turn 2 non-streamed reply STILL appends even though block_count() > 0.
        view.finish_chat_turn_timeline("Second reply");
        assert_eq!(view.chat_timeline.block_count(), 2);
        assert_eq!(view.chat_timeline.sealed_len(), 2);

        // Turn 3 streamed via TextDelta seals without duplicating assistant_text.
        let _ = view.chat_stream.push_event(
            srx_proto::ChatStreamEvent {
                seq: 1,
                session_id: "s-1".to_owned(),
                turn_id: "t-3".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                kind: srx_proto::ChatStreamEventKind::TextDelta {
                    text: "Streamed reply".to_owned(),
                },
            },
            0,
        );
        let _ = view.drain_chat_stream_into_timeline();
        assert!(view.chat_turn_streamed_delta);
        assert!(view.chat_timeline.has_streaming_tail());
        view.finish_chat_turn_timeline("Streamed reply");
        assert_eq!(view.chat_timeline.block_count(), 3);
        assert_eq!(view.chat_timeline.sealed_len(), 3);
        assert!(!view.chat_turn_streamed_delta);
        assert!(!view.chat_timeline.has_streaming_tail());

        view.chat_timeline.clear();
        assert_eq!(view.chat_timeline.block_count(), 0);
    }

    #[test]
    fn oc_switch_session_clears_stale_chat_timeline_and_stream_flag() {
        use super::SharbhDesktopView;
        let mut view =
            SharbhDesktopView::new(None, false, srx_icons::theme::ThemeId::SharbhDark, false);
        view.chat_timeline.push_delta("stale turn output");
        view.chat_timeline.seal_turn();
        view.chat_turn_streamed_delta = true;
        assert_eq!(view.chat_timeline.block_count(), 1);

        let _ = view.oc_switch_session("sess-b".to_owned());
        assert_eq!(view.chat_timeline.block_count(), 0);
        assert!(!view.chat_turn_streamed_delta);
    }

    #[test]
    fn workspace_skill_discovery_rejects_symlinks_and_invalid_slugs() {
        use super::{discover_workspace_skills, is_valid_skill_slug};

        assert!(is_valid_skill_slug("audit-deps"));
        assert!(is_valid_skill_slug("skill_01"));
        assert!(!is_valid_skill_slug(""));
        assert!(!is_valid_skill_slug("../escape"));
        assert!(!is_valid_skill_slug("BadCase"));
        assert!(!is_valid_skill_slug("a/b"));

        let root = std::env::temp_dir().join(format!("srx-ui-skills-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let skills_dir = root.join(".agents/skills");
        assert!(std::fs::create_dir_all(skills_dir.join("valid-skill")).is_ok());
        assert!(std::fs::write(skills_dir.join("valid-skill/SKILL.md"), "# Valid\n").is_ok());
        assert!(std::fs::create_dir_all(skills_dir.join("BadUpper")).is_ok());
        assert!(std::fs::write(skills_dir.join("BadUpper/SKILL.md"), "# Bad\n").is_ok());
        assert!(std::fs::create_dir_all(skills_dir.join("missing-md")).is_ok());
        assert!(std::fs::create_dir_all(skills_dir.join("oversized")).is_ok());
        assert!(
            std::fs::write(
                skills_dir.join("oversized/SKILL.md"),
                vec![b'x'; 256 * 1024 + 1]
            )
            .is_ok()
        );
        #[cfg(unix)]
        {
            let target_dir = root.join("outside-skill");
            assert!(std::fs::create_dir_all(&target_dir).is_ok());
            assert!(std::fs::write(target_dir.join("SKILL.md"), "# Outside\n").is_ok());
            let _ = std::os::unix::fs::symlink(&target_dir, skills_dir.join("sym-dir"));
            assert!(std::fs::create_dir_all(skills_dir.join("sym-file")).is_ok());
            let _ = std::os::unix::fs::symlink(
                target_dir.join("SKILL.md"),
                skills_dir.join("sym-file/SKILL.md"),
            );
        }

        let found = discover_workspace_skills(&root);
        assert_eq!(found, vec!["valid-skill".to_owned()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_slash_routing_switches_modes_drawers_files_and_skills() {
        use super::SharbhDesktopView;
        use crate::gpui_app::SettingsSection;

        let root = std::env::temp_dir().join(format!("srx-ui-slash-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(std::fs::create_dir_all(root.join("src")).is_ok());
        assert!(std::fs::write(root.join("src/main.rs"), "fn main() {}\n").is_ok());
        assert!(std::fs::create_dir_all(root.join(".agents/skills/my-skill")).is_ok());
        assert!(
            std::fs::write(
                root.join(".agents/skills/my-skill/SKILL.md"),
                "# My Skill\n"
            )
            .is_ok()
        );

        let mut view = SharbhDesktopView::with_workspace(
            None,
            Some(root.clone()),
            false,
            srx_icons::theme::ThemeId::SharbhDark,
            false,
        );
        let initial_cards = view.oc.thread_cards.len();

        // /plan <prompt> switches both composer and daemon agent_mode without adding fake cards.
        view.oc.chat_composer.input = "/plan inspect router".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.oc.chat_composer.active_mode, srx_kit::ChatMode::Plan);
        assert_eq!(view.oc.agent_mode, "Plan");
        assert_eq!(
            view.last_submitted_prompt.as_deref(),
            Some("inspect router")
        );
        assert_eq!(view.oc.thread_cards.len(), initial_cards);
        assert!(!view.chat_composer_model.is_streaming());

        // /fast <prompt> keeps composer Fast and falls back daemon agent_mode to Build safely.
        view.oc.chat_composer.input = "/fast quick fix".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.oc.chat_composer.active_mode, srx_kit::ChatMode::Fast);
        assert_eq!(view.oc.agent_mode, "Build");
        assert_eq!(view.last_submitted_prompt.as_deref(), Some("quick fix"));
        assert_eq!(view.oc.thread_cards.len(), initial_cards);
        assert!(!view.chat_composer_model.is_streaming());

        // /<skill> <args> forwards matching discovered workspace skill without fake cards.
        view.oc.chat_composer.input = "/my-skill run audit".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(
            view.last_submitted_prompt.as_deref(),
            Some("/my-skill run audit")
        );
        assert_eq!(view.oc.thread_cards.len(), initial_cards);

        // /browser and /browser <url> open the right-hand Browser drawer and stage URL.
        view.oc.chat_composer.input = "/browser".to_owned();
        view.submit_chat_composer_live();
        assert!(view.inspector_open);
        assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Browser);
        view.oc.chat_composer.input = "/browser https://example.localhost".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.browser_tool.url, "https://example.localhost");
        assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Browser);

        // /media opens Media drawer.
        view.oc.chat_composer.input = "/media".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Media);

        // /plugin and /plugins open Plugins drawer.
        for cmd in ["/plugin", "/plugins"] {
            view.inspector_open = false;
            view.oc.chat_composer.input = cmd.to_owned();
            view.submit_chat_composer_live();
            assert!(view.inspector_open);
            assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Plugins);
        }

        // /schedule opens BackgroundTasks drawer.
        view.oc.chat_composer.input = "/schedule".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.active_drawer_tool, srx_kit::ToolId::BackgroundTasks);

        // /usage opens Settings -> OpenCode -> Models.
        view.oc.chat_composer.input = "/usage".to_owned();
        view.submit_chat_composer_live();
        assert!(view.settings_open);
        assert_eq!(view.settings_section, SettingsSection::OpenCode);
        assert_eq!(
            view.oc.settings.active_page,
            crate::opencode_desk::OpenCodeSettingsPage::Models
        );

        // /terminal toggles the docked terminal drawer.
        assert!(!view.terminal_drawer_open);
        view.oc.chat_composer.input = "/terminal".to_owned();
        view.submit_chat_composer_live();
        assert!(view.terminal_drawer_open);

        // /open <relpath> opens workspace file in editor and blocks traversal.
        view.oc.chat_composer.input = "/open ../secret.txt".to_owned();
        view.submit_chat_composer_live();
        assert!(view.status_message.contains("blocked"));
        view.oc.chat_composer.input = "/open src/main.rs".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(
            view.workspace
                .active_doc
                .as_ref()
                .map(|d| d.rel_path.as_str()),
            Some("src/main.rs")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn composer_tab_and_mode_pill_keep_agent_mode_and_chat_mode_synced() {
        use super::SharbhDesktopView;
        use srx_icons::theme::ThemeId;
        use srx_kit::ChatMode;

        let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
        assert_eq!(view.oc.agent_mode, "Build");
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Agent);

        assert!(view.toggle_composer_build_plan_mode());
        assert_eq!(view.oc.agent_mode, "Plan");
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Plan);

        assert!(view.toggle_composer_build_plan_mode());
        assert_eq!(view.oc.agent_mode, "Build");
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Agent);

        view.cycle_composer_chat_mode_synced();
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Plan);
        assert_eq!(view.oc.agent_mode, "Plan");

        view.cycle_composer_chat_mode_synced();
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Orchestrator);
        assert_eq!(view.oc.agent_mode, "Orchestrator");

        view.cycle_composer_chat_mode_synced();
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Fast);
        assert_eq!(view.oc.agent_mode, "Build");

        view.cycle_composer_chat_mode_synced();
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Agent);
        assert_eq!(view.oc.agent_mode, "Build");

        view.mode_picker_open = true;
        assert!(view.select_composer_mode("Orchestrator"));
        assert!(!view.mode_picker_open);
        assert_eq!(view.oc.agent_mode, "Orchestrator");
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Orchestrator);

        view.oc.chat_composer.input = "/orchestrator audit auth".to_owned();
        view.submit_chat_composer_live();
        assert_eq!(view.oc.agent_mode, "Orchestrator");
        assert_eq!(view.oc.chat_composer.active_mode, ChatMode::Orchestrator);
        assert_eq!(view.last_submitted_prompt.as_deref(), Some("audit auth"));

        let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
        assert!(!kiosk.toggle_composer_build_plan_mode());
        assert_eq!(kiosk.oc.agent_mode, "Build");
        assert_eq!(kiosk.oc.chat_composer.active_mode, ChatMode::Agent);
    }
}
