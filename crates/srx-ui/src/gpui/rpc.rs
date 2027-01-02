//! Daemon RPC methods for approvals, gates, pairing, T3 threads, worktree git
//! ops, plans, proposals, swarm events, outliner live IPC, MCP, and probes
//! (`design/reliability.md` Phase 3 Slice 3).

use crate::OrcaImportPreview;
use crate::daemon::{DesktopLiveAction, DesktopLiveResult};
use crate::gpui::daemon_bridge::{scrub_mcp_call_resp, scrub_mcp_grant_dto};
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::state::SrxCapWriteReport;
use srx_kit::{
    PartRegion, SurfaceError, SwarmSlashCommand, parse_mermaid_flowchart_to_board,
    parse_swarm_slash_command,
};
use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
use srx_proto::{
    ApprovalDecideReq, DispatchRecord, GateCreateReq, GateRecord, GateResolveReq, LoopConfigDto,
    LoopStartRequest, MailboxCheckReq, MailboxMessage, MailboxSendReq, MapRpcRequest, McpCallReq,
    McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq, McpGrantsListResp, McpProbeReq,
    McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp, OrchTaskStatus, PairCreateReq,
    PairRevokeReq, PlanGetRequest, PlanGetResponse, PlanListItem, PlanMutationOp,
    PlanProposalApplyResponse, PlanProposeRequest, ProtoVersion, RelayProbeResp, ReportDraft,
    ReportKind, ReportSymptomKind, ReportValidationResult, SurfaceKind, SwarmEventSubscribeRequest,
    SwarmPushEvent, TaskCreateReq, TaskRecord, VerifySelfTestResp, WorkDispatchManifest,
    WorkDispatchRequest, WorkTaskSpec, WorkerDoneReq, WorkerStartReq,
};
use std::fmt::Write as _;
use std::path::Path;

const MAX_ORCA_MAILBOX_CACHED: usize = 32;

pub(crate) fn sanitize_and_redact_orca_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if srx_proto::is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    LinearSecretMatcher::new().redact(&out).0
}

pub(crate) fn build_approval_decide_req(
    approval_id: String,
    allow: bool,
    note: Option<String>,
    payload_blake3: Option<[u8; 32]>,
) -> ApprovalDecideReq {
    ApprovalDecideReq {
        approval_id,
        allow,
        actor: "desktop-user".to_owned(),
        note,
        payload_blake3,
    }
}

pub(crate) fn approval_decision_status_message(
    approval_id: &str,
    allow: bool,
    note: Option<&str>,
) -> String {
    if allow && note == Some("allow_for_session") {
        format!("Approved {approval_id} for session.")
    } else if allow {
        format!("Approved {approval_id}.")
    } else {
        format!("Denied {approval_id}.")
    }
}

impl SharbhDesktopView {
    /// Approves or denies one pending approval item (blocked in TV kiosk mode).
    pub fn decide_approval(
        &mut self,
        approval_id: String,
        allow: bool,
    ) -> Result<(), SurfaceError> {
        self.decide_approval_with_note(approval_id, allow, None)
    }

    /// Approves or denies one pending approval item with an optional scope note
    /// (for example `"allow_for_session"`). Blocked in TV kiosk mode.
    pub fn decide_approval_with_note(
        &mut self,
        approval_id: String,
        allow: bool,
        note: Option<String>,
    ) -> Result<(), SurfaceError> {
        let bound_digest = if let Some(rec) = self
            .shell
            .live_state()
            .approvals
            .iter()
            .find(|a| a.id == approval_id)
        {
            let elapsed_ms = self.approval_dwell_started_at.map_or(0, |t| {
                u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
            });
            crate::daemon::check_approval_dwell(rec, allow, elapsed_ms)?;
            Some(rec.canonical_payload_blake3())
        } else {
            None
        };
        let req = build_approval_decide_req(approval_id.clone(), allow, note.clone(), bound_digest);
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::DecideApproval(req))?;
        let msg = approval_decision_status_message(&approval_id, allow, note.as_deref());
        self.refresh_daemon();
        let remaining = self
            .shell
            .live_state()
            .pending_approval_count
            .saturating_add(self.shell.live_state().open_gate_count);
        if remaining == 0 && self.approval_capsule_open {
            self.minimize_approval_capsule();
        }
        self.status_message = msg;
        Ok(())
    }

    /// Resolves one open decision gate (blocked in TV kiosk mode).
    pub fn resolve_gate(&mut self, gate_id: String, decision: String) -> Result<(), SurfaceError> {
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ResolveGate(GateResolveReq {
                gate_id: gate_id.clone(),
                actor: "desktop-user".to_owned(),
                decision: decision.clone(),
                note: None,
            }))?;
        let msg = format!("Resolved gate {gate_id}: {decision}.");
        self.refresh_daemon();
        let remaining = self
            .shell
            .live_state()
            .pending_approval_count
            .saturating_add(self.shell.live_state().open_gate_count);
        if remaining == 0 && self.approval_capsule_open {
            self.minimize_approval_capsule();
        }
        self.status_message = msg;
        Ok(())
    }

    /// Creates a new mobile pairing ticket via `srxd` (blocked in TV kiosk mode).
    pub fn create_pair_ticket(&mut self) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreatePair(PairCreateReq {
                surface: "mobile".to_owned(),
                ttl_secs: Some(300),
            }))?;
        if let DesktopLiveResult::Pair(record) = result {
            self.refresh_daemon_with_status(format!("Pair ticket: {}", record.ticket_code));
        } else {
            self.refresh_daemon();
        }
        Ok(())
    }

    /// Creates an Orca orchestration task via `srxd` (blocked in TV kiosk mode).
    pub fn create_orca_task(
        &mut self,
        run_id: String,
        title: String,
        spec: String,
        depends_on: Vec<String>,
    ) -> Result<TaskRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if run_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "run_id must be non-empty".to_owned(),
            ));
        }
        if title.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "task title must be non-empty".to_owned(),
            ));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateTask(TaskCreateReq {
                run_id,
                title,
                spec,
                depends_on,
            }))?;
        let DesktopLiveResult::Task(rec) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for CreateTask".to_owned(),
            ));
        };
        self.refresh_daemon_with_status(format!("Created task {}.", rec.id));
        Ok(rec)
    }

    /// Updates an Orca orchestration task status via `srxd` (blocked in TV kiosk mode).
    pub fn update_orca_task(
        &mut self,
        task_id: String,
        status: srx_proto::OrchTaskStatus,
        note: Option<String>,
    ) -> Result<TaskRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if task_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "task_id must be non-empty".to_owned(),
            ));
        }
        if status == srx_proto::OrchTaskStatus::Dispatched {
            return Err(SurfaceError::Platform(
                "task_update cannot set dispatched directly; use start_orca_worker".to_owned(),
            ));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::UpdateTask(srx_proto::TaskUpdateReq {
                task_id,
                status,
                note,
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            }))?;
        let DesktopLiveResult::Task(rec) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for UpdateTask".to_owned(),
            ));
        };
        self.refresh_daemon_with_status(format!(
            "Updated task {} -> {}.",
            rec.id,
            rec.status.as_str()
        ));
        Ok(rec)
    }

    /// Creates an Orca decision gate via `srxd` (blocked in TV kiosk mode).
    pub fn create_orca_gate(
        &mut self,
        run_id: String,
        task_id: Option<String>,
        question: String,
        options: Vec<String>,
    ) -> Result<GateRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if run_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "run_id must be non-empty".to_owned(),
            ));
        }
        if question.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "gate question must be non-empty".to_owned(),
            ));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateGate(GateCreateReq {
                run_id,
                task_id,
                question,
                options,
            }))?;
        let DesktopLiveResult::GateCreated(rec) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for CreateGate".to_owned(),
            ));
        };
        self.refresh_daemon_with_status(format!("Created gate {}.", rec.id));
        Ok(rec)
    }

    /// Starts an Orca worker dispatch via `srxd` (blocked in TV kiosk mode).
    pub fn start_orca_worker(
        &mut self,
        run_id: String,
        task_id: String,
        agent: String,
        worktree_id: Option<String>,
        target_server: Option<String>,
        inject_prompt: Option<String>,
    ) -> Result<DispatchRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if run_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "run_id must be non-empty".to_owned(),
            ));
        }
        if task_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "task_id must be non-empty".to_owned(),
            ));
        }
        if agent.trim().is_empty() {
            return Err(SurfaceError::Platform("agent must be non-empty".to_owned()));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::StartWorker(WorkerStartReq {
                run_id,
                task_id,
                worktree_id,
                agent,
                command: Vec::new(),
                parent_depth: 0,
                target_server,
                inject_prompt,
            }))?;
        let DesktopLiveResult::Dispatch(rec) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for StartWorker".to_owned(),
            ));
        };
        const MAX_ORCA_DISPATCHES_CACHED: usize = 16;
        self.last_orca_dispatches
            .retain(|d| d.dispatch_id != rec.dispatch_id);
        self.last_orca_dispatches.push(rec.clone());
        if self.last_orca_dispatches.len() > MAX_ORCA_DISPATCHES_CACHED {
            let excess = self.last_orca_dispatches.len() - MAX_ORCA_DISPATCHES_CACHED;
            self.last_orca_dispatches.drain(..excess);
        }
        self.refresh_daemon_with_status(format!("Started worker dispatch {}.", rec.dispatch_id));
        Ok(rec)
    }

    /// Settles an Orca worker dispatch via `srxd` (blocked in TV kiosk mode).
    pub fn finish_orca_worker(
        &mut self,
        task_id: String,
        dispatch_id: String,
        outcome: OrchTaskStatus,
        summary: String,
    ) -> Result<DispatchRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if task_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "task_id must be non-empty".to_owned(),
            ));
        }
        if dispatch_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "dispatch_id must be non-empty".to_owned(),
            ));
        }
        if !matches!(
            outcome,
            OrchTaskStatus::Completed | OrchTaskStatus::Failed | OrchTaskStatus::Blocked
        ) {
            return Err(SurfaceError::Platform(
                "worker outcome must be completed, failed, or blocked".to_owned(),
            ));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::FinishWorker(WorkerDoneReq {
                task_id,
                dispatch_id,
                outcome,
                summary,
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            }))?;
        let DesktopLiveResult::Dispatch(rec) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for FinishWorker".to_owned(),
            ));
        };
        self.last_orca_dispatches
            .retain(|d| d.dispatch_id != rec.dispatch_id);
        self.refresh_daemon_with_status(format!(
            "Settled worker dispatch {} ({}).",
            rec.dispatch_id, rec.status
        ));
        Ok(rec)
    }

    /// Sends an Orca mailbox message via `srxd` (blocked in TV kiosk mode).
    pub fn send_orca_mailbox(
        &mut self,
        run_id: String,
        recipient: String,
        body: String,
    ) -> Result<MailboxMessage, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if run_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "run_id must be non-empty".to_owned(),
            ));
        }
        if recipient.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "recipient must be non-empty".to_owned(),
            ));
        }
        if body.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "mailbox body must be non-empty".to_owned(),
            ));
        }
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::SendMailbox(MailboxSendReq {
                run_id,
                sender: "desktop-user".to_owned(),
                recipient,
                body,
            }))?;
        let DesktopLiveResult::MailboxMessage(mut msg) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for SendMailbox".to_owned(),
            ));
        };
        msg.sender = sanitize_and_redact_orca_text(&msg.sender);
        msg.recipient = sanitize_and_redact_orca_text(&msg.recipient);
        msg.body = sanitize_and_redact_orca_text(&msg.body);
        self.last_orca_mailbox.push(msg.clone());
        if self.last_orca_mailbox.len() > MAX_ORCA_MAILBOX_CACHED {
            let excess = self.last_orca_mailbox.len() - MAX_ORCA_MAILBOX_CACHED;
            self.last_orca_mailbox.drain(0..excess);
        }
        self.status_message = format!("Sent mailbox message {}.", msg.id);
        Ok(msg)
    }

    /// Checks Orca mailbox messages via `srxd` (forces `mark_read = false` on TV kiosk).
    pub fn check_orca_mailbox(
        &mut self,
        run_id: String,
        recipient: String,
        mark_read: bool,
    ) -> Result<Vec<MailboxMessage>, SurfaceError> {
        if run_id.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "run_id must be non-empty".to_owned(),
            ));
        }
        if recipient.trim().is_empty() {
            return Err(SurfaceError::Platform(
                "recipient must be non-empty".to_owned(),
            ));
        }
        let effective_mark_read = if self.shell.is_kiosk_tv() {
            false
        } else {
            mark_read
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CheckMailbox(MailboxCheckReq {
                run_id,
                recipient,
                mark_read: effective_mark_read,
            }))?;
        let DesktopLiveResult::MailboxMessages(mut msgs) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for CheckMailbox".to_owned(),
            ));
        };
        for msg in &mut msgs {
            msg.sender = sanitize_and_redact_orca_text(&msg.sender);
            msg.recipient = sanitize_and_redact_orca_text(&msg.recipient);
            msg.body = sanitize_and_redact_orca_text(&msg.body);
        }
        let start = msgs.len().saturating_sub(MAX_ORCA_MAILBOX_CACHED);
        self.last_orca_mailbox = msgs[start..].to_vec();
        self.status_message = format!("Checked {} mailbox message(s).", msgs.len());
        Ok(msgs)
    }

    /// Opens the inline Orca mailbox composer (blocked in TV kiosk mode).
    pub fn orca_open_mailbox_composer(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.orca_close_task_composer();
        self.orca_close_gate_composer();
        self.orca_mailbox_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OrcaMailboxBody)
    }

    /// Closes the inline Orca mailbox composer and clears its draft buffer.
    pub fn orca_close_mailbox_composer(&mut self) {
        self.orca_mailbox_composer_open = false;
        self.orca_mailbox_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OrcaMailboxBody {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Opens the inline Orca task composer (blocked in TV kiosk mode).
    pub fn orca_open_task_composer(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.orca_close_mailbox_composer();
        self.orca_close_gate_composer();
        self.orca_task_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OrcaTaskTitle)
    }

    /// Closes the inline Orca task composer and clears its draft buffer.
    pub fn orca_close_task_composer(&mut self) {
        self.orca_task_composer_open = false;
        self.orca_task_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OrcaTaskTitle {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Submits the inline Orca task composer draft via `srxd` (blocked in TV kiosk mode).
    pub fn orca_submit_task_composer(&mut self) -> Result<TaskRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let title = self.orca_task_draft.trim().to_owned();
        if title.is_empty() {
            return Err(SurfaceError::Platform(
                "Enter a task title first.".to_owned(),
            ));
        }
        let run_id = self
            .selected_run
            .clone()
            .or_else(|| self.shell.live_state().runs.first().map(|r| r.id.clone()))
            .ok_or_else(|| {
                SurfaceError::Platform("Select or start a run before creating a task.".to_owned())
            })?;
        let rec = self.create_orca_task(run_id, title, String::new(), Vec::new())?;
        self.orca_close_task_composer();
        Ok(rec)
    }

    /// Opens the inline Orca decision gate composer (blocked in TV kiosk mode).
    pub fn orca_open_gate_composer(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.orca_close_mailbox_composer();
        self.orca_close_task_composer();
        self.orca_gate_composer_open = true;
        self.focus_input(crate::gpui_app::InputTarget::OrcaGateQuestion)
    }

    /// Closes the inline Orca decision gate composer and clears its draft buffer.
    pub fn orca_close_gate_composer(&mut self) {
        self.orca_gate_composer_open = false;
        self.orca_gate_draft.clear();
        if self.active_input == crate::gpui_app::InputTarget::OrcaGateQuestion {
            self.active_input = crate::gpui_app::InputTarget::None;
        }
    }

    /// Submits the inline Orca gate composer draft via `srxd` (blocked in TV kiosk mode).
    pub fn orca_submit_gate_composer(&mut self) -> Result<GateRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let question = self.orca_gate_draft.trim().to_owned();
        if question.is_empty() {
            return Err(SurfaceError::Platform(
                "Enter a gate question first.".to_owned(),
            ));
        }
        let run_id = self
            .selected_run
            .clone()
            .or_else(|| self.shell.live_state().runs.first().map(|r| r.id.clone()))
            .ok_or_else(|| {
                SurfaceError::Platform("Select or start a run before creating a gate.".to_owned())
            })?;
        let rec = self.create_orca_gate(
            run_id,
            None,
            question,
            vec!["approve".to_owned(), "reject".to_owned()],
        )?;
        self.orca_close_gate_composer();
        Ok(rec)
    }

    /// Cycles the Orca mailbox target selector (`@all` -> `@idle` -> `@worktree:<id>` -> `@all`).
    pub fn orca_cycle_mailbox_recipient(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let next = match self.orca_mailbox_recipient.as_str() {
            "@all" => "@idle".to_owned(),
            "@idle" => {
                if let Some(wt) = self.selected_worktree.as_deref() {
                    format!("@worktree:{wt}")
                } else {
                    "@all".to_owned()
                }
            }
            _ => "@all".to_owned(),
        };
        self.orca_mailbox_recipient = next.clone();
        Ok(next)
    }

    /// Submits the inline Orca mailbox composer draft via `srxd` (blocked in TV kiosk mode).
    pub fn orca_submit_mailbox_message(&mut self) -> Result<MailboxMessage, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let body = self.orca_mailbox_draft.trim().to_owned();
        if body.is_empty() {
            return Err(SurfaceError::Platform(
                "Enter a mailbox message first.".to_owned(),
            ));
        }
        let run_id = self
            .selected_run
            .clone()
            .or_else(|| self.shell.live_state().runs.first().map(|r| r.id.clone()))
            .ok_or_else(|| {
                SurfaceError::Platform(
                    "Select or start a run before sending a mailbox message.".to_owned(),
                )
            })?;
        let msg = self.send_orca_mailbox(run_id, self.orca_mailbox_recipient.clone(), body)?;
        self.orca_close_mailbox_composer();
        Ok(msg)
    }

    /// Previews an `orca.yaml` import passively with `auto_run_denied = true`.
    pub fn preview_orca_yaml_import(
        &mut self,
        raw: &str,
    ) -> Result<OrcaImportPreview, srx_kit::TerminalImportError> {
        let preview = self.shell.preview_orca_yaml(raw)?;
        self.status_message = format!(
            "Previewed orca.yaml ({} ignored unsafe key(s), auto_run_denied={}).",
            preview.ignored_unsafe_keys.len(),
            preview.auto_run_denied
        );
        Ok(preview)
    }

    /// Revokes one paired device record via `srxd` (blocked in TV kiosk mode).
    pub fn revoke_pair(&mut self, device_id: String) -> Result<(), SurfaceError> {
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::RevokePair(PairRevokeReq {
                device_id: device_id.clone(),
            }))?;
        self.refresh_daemon_with_status(format!("Revoked pair {device_id}."));
        Ok(())
    }

    const T3_PROVIDERS: [&'static str; 7] = [
        "claude",
        "codex",
        "opencode",
        "cursor",
        "grok",
        "antigravity",
        "local",
    ];

    pub(crate) fn next_t3_provider(&self) -> &'static str {
        let cur = self
            .oc
            .active_thread_id
            .as_deref()
            .and_then(|id| self.oc.threads.iter().find(|t| t.id == id))
            .map(|t| t.provider.as_str())
            .unwrap_or(self.settings_desk.model.default_thread_provider.as_str());
        let idx = Self::T3_PROVIDERS
            .iter()
            .position(|&p| p == cur)
            .unwrap_or(0);
        Self::T3_PROVIDERS[(idx + 1) % Self::T3_PROVIDERS.len()]
    }

    /// Approves one newly paired device record via `srxd` (fail-closed in TV kiosk mode).
    pub fn approve_pair(&mut self, device_id: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ApprovePairDevice(
                srx_proto::PairApproveReq {
                    device_id: device_id.clone(),
                    approve: true,
                    actor: "desktop-ui".to_owned(),
                },
            ))?;
        self.refresh_daemon_with_status(format!("Approved device {device_id}."));
        Ok(self.status_message.clone())
    }

    /// Creates a Thread Hub record via `srxd` when live or locally in offline mode.
    pub fn create_t3_thread(
        &mut self,
        title: String,
        provider: String,
        model: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let env_mode = if self.settings_desk.model.default_thread_env_mode == "local" {
            srx_proto::ThreadEnvMode::Local
        } else {
            srx_proto::ThreadEnvMode::Worktree
        };
        let thread = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::CreateThread(
                    srx_proto::ThreadCreateReq {
                        title,
                        provider,
                        model,
                        env_mode,
                        worktree_id: self.selected_worktree.clone(),
                        branch: None,
                    },
                ))? {
                DesktopLiveResult::Thread(t) => t,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected thread create response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadRecord {
                id: format!("thr-local-{}", self.oc.threads.len() + 1),
                title,
                provider,
                model,
                env_mode,
                worktree_id: self.selected_worktree.clone(),
                session_id: None,
                status: srx_proto::ThreadStatus::Active,
                turn_count: 0,
                queued_count: 0,
                created_ns: 0,
                updated_ns: 0,
            }
        };
        let id = thread.id.clone();
        self.status_message = format!(
            "Created thread {} [{}/{}].",
            thread.id, thread.provider, thread.model
        );
        if let Some(pos) = self.oc.threads.iter().position(|t| t.id == thread.id) {
            self.oc.threads[pos] = thread;
        } else {
            self.oc.threads.push(thread);
        }
        self.oc.active_thread_id = Some(id);
        Ok(self.status_message.clone())
    }

    /// Selects an active Thread Hub thread and syncs its worktree selection when present.
    pub fn select_t3_thread(&mut self, thread_id: String) {
        let Some(thread) = self.oc.threads.iter().find(|t| t.id == thread_id).cloned() else {
            return;
        };
        self.oc.active_thread_id = Some(thread.id);
        if let Some(wt_id) = thread.worktree_id {
            self.selected_worktree = Some(wt_id);
        }
        self.status_message = format!("Selected thread {}.", thread.title);
    }

    /// Cycles the Thread Hub provider filter (`all -> claude -> codex -> opencode -> local`).
    pub fn cycle_thread_provider_filter(&mut self) -> String {
        const FILTERS: [&str; 5] = ["all", "claude", "codex", "opencode", "local"];
        let cur = if self.oc.thread_provider_filter.is_empty() {
            "all"
        } else {
            self.oc.thread_provider_filter.as_str()
        };
        let idx = FILTERS.iter().position(|&p| p == cur).unwrap_or(0);
        let next = FILTERS[(idx + 1) % FILTERS.len()].to_owned();
        self.oc.thread_provider_filter = next.clone();
        self.status_message = format!("Thread filter: {next}.");
        next
    }

    /// Submits the current chat composer text into the active thread as `Steer` or `Queue`.
    pub fn submit_composer_to_active_thread(
        &mut self,
        mode: srx_proto::ThreadQueueMode,
    ) -> Result<String, SurfaceError> {
        let prompt = self.oc.chat_composer.input.trim().to_owned();
        if prompt.is_empty() {
            return Err(SurfaceError::Platform(
                "composer prompt is empty".to_owned(),
            ));
        }
        let msg = self.queue_active_thread_prompt(mode, prompt)?;
        self.oc.chat_composer.input.clear();
        Ok(msg)
    }

    /// Cycles the active thread's provider/model through the T3 Code provider roster.
    pub fn cycle_active_thread_provider(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let next_provider = self.next_t3_provider().to_owned();
        let Some(tid) = self.oc.active_thread_id.clone() else {
            self.settings_desk.model.default_thread_provider = next_provider.clone();
            self.status_message = format!("Default thread provider: {next_provider}.");
            return Ok(self.status_message.clone());
        };
        if self.shell.live_state().connected {
            if let DesktopLiveResult::Thread(updated) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::SwitchThreadModel(
                        srx_proto::ThreadSwitchModelReq {
                            thread_id: tid.clone(),
                            provider: next_provider.clone(),
                            model: "default".to_owned(),
                            reason: Some("gpui cycle".to_owned()),
                        },
                    ))?
                && let Some(pos) = self.oc.threads.iter().position(|t| t.id == updated.id)
            {
                self.oc.threads[pos] = updated;
            }
        } else if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            t.provider = next_provider.clone();
            t.model = "default".to_owned();
        }
        self.status_message = format!("Thread {tid} switched to {next_provider}/default.");
        Ok(self.status_message.clone())
    }

    /// Queues or steers a prompt into the active thread.
    pub fn queue_active_thread_prompt(
        &mut self,
        mode: srx_proto::ThreadQueueMode,
        prompt: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let item = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::QueueThreadPrompt(
                    srx_proto::ThreadQueuePushReq {
                        thread_id: tid.clone(),
                        mode,
                        prompt,
                    },
                ))? {
                DesktopLiveResult::ThreadQueueItem(it) => it,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected thread queue response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadQueueItem {
                id: format!("q-local-{}", self.oc.thread_queue.len() + 1),
                thread_id: tid.clone(),
                mode,
                prompt,
                delivered: false,
                created_ns: 0,
            }
        };
        self.oc.thread_queue.push(item);
        if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            t.queued_count = t.queued_count.saturating_add(1);
        }
        self.status_message = format!("Queued ({mode:?}) prompt on thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Hands off the active thread with secret scrubbing to `target_provider`.
    pub fn handoff_active_thread(
        &mut self,
        target_provider: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::HandoffThread(
                    srx_proto::ThreadHandoffReq {
                        source_thread_id: tid.clone(),
                        target_provider: target_provider.clone(),
                        target_model: "default".to_owned(),
                        summary: None,
                        create_worktree: false,
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            t.provider = target_provider.clone();
            t.model = "default".to_owned();
        }
        self.status_message = format!("Handed off thread {tid} to {target_provider}.");
        Ok(self.status_message.clone())
    }

    /// Archives the active Thread Hub thread (`CMD_THREAD_ARCHIVE`).
    pub fn archive_active_thread(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::ArchiveThread(
                    srx_proto::ThreadArchiveReq {
                        thread_id: tid.clone(),
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            t.status = srx_proto::ThreadStatus::Archived;
        }
        self.status_message = format!("Archived thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Settles the active Thread Hub thread (`CMD_THREAD_SETTLE`).
    pub fn settle_active_thread(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::SettleThread(
                    srx_proto::ThreadSettleReq {
                        thread_id: tid.clone(),
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            if t.status == srx_proto::ThreadStatus::Archived {
                return Err(SurfaceError::Platform(format!(
                    "cannot settle archived thread: {tid}"
                )));
            }
            t.status = srx_proto::ThreadStatus::Settled;
        }
        self.status_message = format!("Settled thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Reopens the active settled Thread Hub thread (`CMD_THREAD_UNSETTLE`).
    pub fn unsettle_active_thread(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::UnsettleThread(
                    srx_proto::ThreadUnsettleReq {
                        thread_id: tid.clone(),
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            if t.status == srx_proto::ThreadStatus::Archived {
                return Err(SurfaceError::Platform(format!(
                    "cannot unsettle archived thread: {tid}"
                )));
            }
            t.status = srx_proto::ThreadStatus::Active;
        }
        self.status_message = format!("Unsettled thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Records a turn checkpoint for the active thread.
    pub fn checkpoint_active_thread(&mut self, label: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let next_turn = self
            .oc
            .threads
            .iter()
            .find(|t| t.id == tid)
            .map_or(1, |t| t.turn_count.saturating_add(1));
        let cp = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::CreateCheckpoint(
                    srx_proto::ThreadCheckpointCreateReq {
                        thread_id: tid.clone(),
                        turn_index: next_turn,
                        label: Some(label),
                    },
                ))? {
                DesktopLiveResult::ThreadCheckpoint(c) => c,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected checkpoint response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadCheckpointRecord {
                id: format!("cp-local-{}", self.oc.thread_checkpoints.len() + 1),
                thread_id: tid.clone(),
                turn_index: next_turn,
                label,
                tree_oid: "0000000000000000000000000000000000000000".to_owned(),
                diff_summary: String::new(),
                created_ns: 0,
                reverted: false,
            }
        };
        let cp_id = cp.id.clone();
        if let Some(t) = self.oc.threads.iter_mut().find(|t| t.id == tid) {
            t.turn_count = cp.turn_index;
        }
        self.oc.thread_checkpoints.push(cp);
        self.status_message = format!("Saved checkpoint {cp_id} for thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Reverts the active thread to a specific checkpoint (optionally `expected_tree_oid`-guarded).
    pub fn revert_thread_checkpoint(
        &mut self,
        checkpoint_id: String,
        expected_tree_oid: Option<String>,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::RevertCheckpoint(
                    srx_proto::ThreadCheckpointRevertReq {
                        thread_id: tid.clone(),
                        checkpoint_id: checkpoint_id.clone(),
                        revert_files: true,
                        expected_tree_oid,
                    },
                ))?;
            self.refresh_daemon();
        }
        self.status_message = format!("Reverted thread {tid} to checkpoint {checkpoint_id}.");
        Ok(self.status_message.clone())
    }

    /// Reverts the active thread to its latest recorded checkpoint.
    pub fn revert_latest_thread_checkpoint(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.oc.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let Some(cp) = self
            .oc
            .thread_checkpoints
            .iter()
            .rev()
            .find(|c| c.thread_id == tid)
            .cloned()
        else {
            return Err(SurfaceError::Platform(
                "no checkpoints recorded for active thread".to_owned(),
            ));
        };
        self.revert_thread_checkpoint(cp.id, None)
    }

    /// Commits staged changes in the selected worktree.
    pub fn commit_selected_worktree(&mut self, message: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let trimmed_msg = message.trim();
        if trimmed_msg.is_empty() {
            return Err(SurfaceError::Platform(
                "commit message cannot be empty".to_owned(),
            ));
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreeCommitted(resp) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::CommitWorktree(
                        srx_proto::WorktreeCommitReq {
                            worktree_id: wt_id.clone(),
                            message: trimmed_msg.to_owned(),
                            stage_all: true,
                        },
                    ))?
        {
            self.status_message = format!(
                "Committed {} on {} ({}).",
                resp.commit_oid, resp.branch, resp.summary
            );
            return Ok(self.status_message.clone());
        }
        self.status_message = format!("Commit staged for worktree {wt_id} (offline preview).");
        Ok(self.status_message.clone())
    }

    /// Pushes the selected worktree branch when policy allows non-air-gap egress.
    pub fn push_selected_worktree(&mut self, remote: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if matches!(
            self.shell.live_state().egress_tier,
            None | Some(srx_proto::EgressTier::AirgapLocal)
        ) {
            self.status_message = "Worktree push blocked in AirgapLocal mode.".to_owned();
            return Err(SurfaceError::Platform(self.status_message.clone()));
        }
        let trimmed_remote = remote.trim();
        if trimmed_remote.is_empty()
            || trimmed_remote.starts_with('-')
            || trimmed_remote
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(SurfaceError::Platform("invalid git remote name".to_owned()));
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreePushed(resp) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::PushWorktree(
                        srx_proto::WorktreePushReq {
                            worktree_id: wt_id.clone(),
                            remote: Some(trimmed_remote.to_owned()),
                            set_upstream: false,
                            approval_actor: Some("desktop-operator".to_owned()),
                        },
                    ))?
        {
            self.status_message = format!(
                "Pushed {} to {} ({}).",
                resp.branch, resp.remote, resp.message
            );
            return Ok(self.status_message.clone());
        }
        self.status_message =
            format!("Push unavailable for worktree {wt_id} to {trimmed_remote} (offline).");
        Err(SurfaceError::Platform(self.status_message.clone()))
    }

    /// Drafts an offline pull request summary for the selected worktree.
    pub fn draft_selected_worktree_pr(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        let base_branch = self.settings_desk.model.default_pr_base_branch.clone();
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreePrDraft(draft) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::DraftWorktreePr(
                        srx_proto::WorktreePrDraftReq {
                            worktree_id: wt_id.clone(),
                            base_branch: Some(base_branch.clone()),
                            title: None,
                        },
                    ))?
        {
            self.status_message = format!("Drafted PR: {} ({}).", draft.title, draft.head_branch);
            self.oc.last_pr_draft = Some(draft);
            return Ok(self.status_message.clone());
        }
        let draft = srx_proto::WorktreePrDraftResp {
            worktree_id: wt_id.clone(),
            head_branch: wt_id,
            base_branch,
            title: "Draft PR (offline preview)".to_owned(),
            body_markdown: "Connect to srxd to compute live diff summary.".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
        };
        self.status_message = format!("Drafted PR: {}.", draft.title);
        self.oc.last_pr_draft = Some(draft);
        Ok(self.status_message.clone())
    }

    /// Persists the current desktop settings (including T3 Code controls) to `srxd`.
    pub fn persist_settings_to_daemon(&mut self) {
        if self.shell.is_kiosk_tv() || !self.shell.live_state().connected {
            return;
        }
        let req = self
            .settings_desk
            .to_settings_update_req(self.shell.workspace_trusted());
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::SettingsUpdate(Box::new(req)))
        {
            Ok(DesktopLiveResult::Settings(dto)) => {
                self.settings_desk.apply_settings_dto(&dto);
                self.roam.workspace.show_all_things = dto.roam_show_all_things;
                self.roam
                    .set_chat_mode(match dto.roam_chat_mode_default.as_str() {
                        "people" => srx_proto::RoamChatMode::People,
                        "agent" => srx_proto::RoamChatMode::Agent,
                        _ => srx_proto::RoamChatMode::Auto,
                    });
                self.oc.chat_composer.selected_model = dto.active_model.clone();
                self.oc.chat_composer.thinking_level = dto.thinking_level.clone();
            }
            Ok(_) => {}
            Err(e) => {
                self.status_message = format!("Settings save failed: {e}");
            }
        }
    }

    /// Runs a dry-run `PLAN_PROPOSE` RPC and stages the returned proposal for review.
    pub fn propose_plan_dry_run(&mut self, topic: String) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                topic,
                epic: None,
                budget_micro_usd: None,
                max_rounds: None,
                dry_run: true,
                council: false,
                batch: None,
            }))?;
        if let DesktopLiveResult::PlanProposal(resp) = result {
            self.status_message = format!(
                "Proposal staged: {} entry(s), valid={}.",
                resp.batch.entries.len(),
                resp.valid
            );
        }
        Ok(())
    }

    /// Applies the active proposal review batch against `srxd` (blocked in TV kiosk mode).
    pub fn apply_active_proposal(&mut self) -> Result<(), SurfaceError> {
        match self.shell.apply_active_proposal(None)? {
            PlanProposalApplyResponse::Applied { applied_count, .. } => {
                self.refresh_daemon_with_status(format!(
                    "Applied {applied_count} proposal entry(s)."
                ));
            }
            PlanProposalApplyResponse::Conflict { conflicts } => {
                self.status_message = format!("Proposal conflict: {} issue(s).", conflicts.len());
            }
        }
        Ok(())
    }

    /// Toggles selection for one proposal checklist entry and updates status feedback.
    pub fn toggle_proposal_entry(&mut self, index: usize) -> bool {
        let Some(review) = self.shell.proposal_review.as_mut() else {
            return false;
        };
        let state = review.toggle_entry(index);
        self.status_message = format!(
            "Proposal selection: {}/{}.",
            review.selected_count(),
            review.total_count()
        );
        state
    }

    /// Selects every entry in the active proposal checklist.
    pub fn select_all_proposal_entries(&mut self) {
        if let Some(review) = self.shell.proposal_review.as_mut() {
            review.select_all();
            self.status_message = format!(
                "Proposal selection: {}/{}.",
                review.selected_count(),
                review.total_count()
            );
        }
    }

    /// Clears selection on every entry in the active proposal checklist.
    pub fn clear_all_proposal_entries(&mut self) {
        if let Some(review) = self.shell.proposal_review.as_mut() {
            review.clear_all();
            self.status_message = format!("Proposal selection: 0/{}.", review.total_count());
        }
    }

    /// Discards the currently open proposal review batch.
    pub fn discard_active_proposal(&mut self) {
        self.shell.discard_proposal_review();
        self.status_message = "Discarded active proposal.".to_owned();
    }

    /// Runs a read-only offline `/map` query against `srxd`.
    pub fn query_workspace_map(&mut self, query: String) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::QueryMap(MapRpcRequest {
                query,
                max_depth: 3,
            }))?;
        if let DesktopLiveResult::Map(resp) = result {
            self.status_message = format!(
                "Map scanned {} files ({} nodes, {}).",
                resp.total_scanned,
                resp.nodes.len(),
                resp.completeness
            );
            self.last_map = Some(resp);
        }
        Ok(())
    }

    /// Applies polled swarm push events, deduplicating replays and auto-refreshing `plan/`.
    pub fn apply_polled_swarm_events(&mut self, events: Vec<SwarmPushEvent>) -> usize {
        let mut new_count = 0usize;
        let mut saw_plan_event = false;
        for ev in events {
            let is_plan = ev.kind.starts_with("plan_");
            if self.shell.apply_swarm_push(ev) {
                new_count = new_count.saturating_add(1);
                if is_plan {
                    saw_plan_event = true;
                }
            }
        }
        if saw_plan_event {
            let _ = self.load_plan_graph();
        }
        if new_count > 0 {
            self.status_message = if saw_plan_event {
                format!("Synced roadmap from live plan event ({new_count} new).")
            } else {
                format!(
                    "Received {new_count} swarm push event(s) (buffered={}).",
                    self.shell.swarm_events.len()
                )
            };
        }
        new_count
    }

    /// Subscribes read-only to live `SWARM_EVENT_PUSH` updates from `srxd`.
    pub fn poll_swarm_events(&mut self, max_events: u32) -> Result<usize, SurfaceError> {
        let req = SwarmEventSubscribeRequest {
            run_id: None,
            max_events: max_events.clamp(1, 64),
        };
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::SubscribeSwarmEvents(req))?
        {
            DesktopLiveResult::SwarmEvents(events) => Ok(self.apply_polled_swarm_events(events)),
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Parses and dispatches a `FF-135`/`FF-136` swarm slash command over live `srxd` IPC.
    pub fn dispatch_swarm_slash(&mut self, command_line: &str) -> Result<String, SurfaceError> {
        if command_line.trim() == "/plan-review" {
            return self
                .shell
                .proposal_review
                .as_ref()
                .ok_or_else(|| SurfaceError::Platform("no active proposal review".to_owned()))
                .map(|r| r.render_diff_summary());
        }
        let Some(env) = parse_swarm_slash_command(command_line, None)? else {
            return Err(SurfaceError::Platform(
                "unrecognized swarm slash command".to_owned(),
            ));
        };
        match env.command {
            SwarmSlashCommand::Hyperplan | SwarmSlashCommand::Brainstorm => {
                let topic = if env.args.topic.trim().is_empty() {
                    "desktop-plan".to_owned()
                } else {
                    env.args.topic
                };
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                        topic,
                        epic: env.args.epic,
                        budget_micro_usd: env.args.budget_micro_usd,
                        max_rounds: env.args.max_rounds,
                        dry_run: env.args.dry_run,
                        council: env.args.council,
                        batch: None,
                    }))?;
                match result {
                    DesktopLiveResult::PlanProposal(resp) => {
                        let summary = format!(
                            "Proposal staged: {} entry(s), valid={}, council={}.",
                            resp.batch.entries.len(),
                            resp.valid,
                            env.args.council
                        );
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
            SwarmSlashCommand::Map | SwarmSlashCommand::Scout => {
                self.query_workspace_map(env.args.topic)?;
                Ok(self.status_message.clone())
            }
            SwarmSlashCommand::PlanReview => {
                let review = self.shell.proposal_review.as_ref().ok_or_else(|| {
                    SurfaceError::Platform("no active proposal review".to_owned())
                })?;
                Ok(review.render_diff_summary())
            }
            SwarmSlashCommand::Work => {
                let epic_key = env.args.epic.unwrap_or_else(|| "e-desktop".to_owned());
                let task_key = if env.args.topic.trim().is_empty() {
                    "t-work".to_owned()
                } else {
                    env.args.topic
                };
                let verify_cmd = env
                    .args
                    .verify_cmd
                    .unwrap_or_else(|| "cargo test".to_owned());
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::DispatchWork(WorkDispatchRequest {
                        manifest: WorkDispatchManifest {
                            epic_key: epic_key.clone(),
                            tasks: vec![WorkTaskSpec {
                                key: task_key,
                                depends_on: Vec::new(),
                                owned_globs: Vec::new(),
                                verify_cmd,
                            }],
                            max_concurrency: 1,
                            budget_micro_usd: env.args.budget_micro_usd.unwrap_or(500_000),
                        },
                        dry_run: env.args.dry_run,
                        preset: env.args.preset,
                    }))?;
                match result {
                    DesktopLiveResult::WorkDispatched(resp) => {
                        let summary = format!(
                            "Work dispatched: epic={}, valid={}, waves={}, cap={}, dry_run={}.",
                            epic_key,
                            resp.valid,
                            resp.waves.len(),
                            resp.concurrency_cap,
                            resp.dry_run
                        );
                        self.last_work_dispatch = Some(resp);
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
            SwarmSlashCommand::Loop => {
                let task_key = if env.args.topic.trim().is_empty() {
                    "t-loop".to_owned()
                } else {
                    env.args.topic
                };
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::StartLoop(LoopStartRequest {
                        task_key,
                        config: LoopConfigDto {
                            verify_cmd: env.args.verify_cmd.unwrap_or_default(),
                            max_generations: env.args.max_rounds.unwrap_or(10),
                            max_attempts_per_generation: 3,
                            max_stalls: 3,
                            task_usd_cap_micros: env.args.budget_micro_usd.unwrap_or(500_000),
                        },
                        dry_run: env.args.dry_run,
                        preset: env.args.preset,
                    }))?;
                match result {
                    DesktopLiveResult::LoopStarted(resp) => {
                        let summary = format!(
                            "Loop started: task={}, accepted={}, gen={}/{}, dry_run={}.",
                            resp.task_key,
                            resp.accepted,
                            resp.generation,
                            resp.max_generations,
                            resp.dry_run
                        );
                        self.last_loop_start = Some(resp);
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
        }
    }

    /// Drafts and scrubs a `/report` diagnostic payload (`K-INV-12`, `INV-SURF-10`).
    pub fn draft_sanitized_report(
        &mut self,
        title: String,
        body: String,
        repo_root: &str,
        home_dir: &str,
    ) -> Result<ReportValidationResult, SurfaceError> {
        let mut draft = ReportDraft {
            schema_version: ProtoVersion::CURRENT,
            kind: ReportKind::Bug,
            surface: if self.shell.is_kiosk_tv() {
                SurfaceKind::TvKiosk
            } else {
                SurfaceKind::DesktopGui
            },
            symptom_kind: Some(ReportSymptomKind::WrongResult),
            title,
            rendered_body: body,
            crate_scope: Some("srx-ui".to_owned()),
            labels: vec!["ui".to_owned()],
        };
        let validation = self
            .shell
            .prepare_report_draft(&mut draft, repo_root, home_dir)?;
        let mut hex = String::with_capacity(64);
        for b in validation.body_sha256.0 {
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.status_message = format!("Report drafted (sha256={}).", &hex[..12]);
        self.active_report_draft = Some(draft);
        self.active_report_validation = Some(validation.clone());
        Ok(validation)
    }

    /// Clears the active `/report` diagnostic draft and validation preview.
    pub fn clear_report_draft(&mut self) {
        self.active_report_draft = None;
        self.active_report_validation = None;
        self.status_message = "Cleared report draft.".to_owned();
    }

    /// Flushes scrubbed `.srxcap` telemetry metadata into `dir/desktop.srxcap`.
    pub fn export_srxcap_snapshot(
        &mut self,
        dir: &Path,
    ) -> Result<SrxCapWriteReport, SurfaceError> {
        let report = self.shell.flush_telemetry(dir, "desktop.srxcap")?;
        self.status_message = format!(
            "Exported .srxcap ({} B, pruned={}).",
            report.bytes_written, report.pruned_files
        );
        Ok(report)
    }

    /// Queries read-only status from `srx-index`, `srx-verify`, and `srx-relay` via `srxd`.
    /// Toggles the peer `MainStage` Outliner view without mutating `WorkspaceMode`.
    pub fn toggle_outliner_view(&mut self) {
        self.outliner.active = !self.outliner.active;
        if self.outliner.active && self.outliner.active_rel_path.is_empty() {
            self.open_journal_view();
        } else {
            self.mark_region_dirty(PartRegion::MainStage);
        }
    }

    /// Activates the peer `MainStage` Outliner view on today's real journal file.
    pub fn open_journal_view(&mut self) {
        if self.outliner.vault_root.is_none()
            && let Some(ws_root) = self.workspace.root.clone()
            && crate::gpui::outliner::DesktopOutlinerState::is_marked_vault(&ws_root)
        {
            self.outliner.vault_root = Some(ws_root);
        }
        self.outliner.sync_vault_settings();
        let rel_path = crate::gpui::outliner::DesktopOutlinerState::today_journal_rel_path(
            self.outliner.vault_root.as_deref(),
        );
        self.open_outliner_page_by_rel_path(rel_path, None);
    }

    /// Opens a vault note by relative path (or starter buffer if absent) and refreshes live graph data.
    pub fn open_outliner_page_by_rel_path(&mut self, rel_path: String, block_uuid: Option<String>) {
        self.open_outliner_page_by_rel_path_inner(rel_path, block_uuid, true);
    }

    /// Navigates back in the outliner page history without resetting the forward stack.
    pub fn navigate_outliner_back(&mut self) {
        if let Some(prev) = self.outliner.go_back_rel_path() {
            self.open_outliner_page_by_rel_path_inner(prev, None, false);
        }
    }

    /// Navigates forward in the outliner page history.
    pub fn navigate_outliner_forward(&mut self) {
        if let Some(next) = self.outliner.go_forward_rel_path() {
            self.open_outliner_page_by_rel_path_inner(next, None, false);
        }
    }

    fn open_outliner_page_by_rel_path_inner(
        &mut self,
        rel_path: String,
        block_uuid: Option<String>,
        record_history: bool,
    ) {
        if record_history {
            self.outliner.record_history_visit(&rel_path);
        } else {
            self.outliner
                .recent_pages
                .retain(|p| !p.eq_ignore_ascii_case(&rel_path));
            self.outliner.recent_pages.insert(0, rel_path.clone());
            self.outliner.recent_pages.truncate(16);
        }
        self.outliner.active = true;
        self.outliner.active_tab = crate::gpui::outliner::DesktopOutlinerTab::Notes;
        self.outliner.sync_vault_settings();
        let read_root = self
            .outliner
            .vault_root
            .clone()
            .or_else(|| self.workspace.root.clone());
        let settings = crate::gpui::outliner::read_configured_vault_settings(read_root.as_deref());
        let journal_prefix = format!("{}/", settings.journals_dir.trim_matches('/'));
        let make_starter = |path: &str| {
            let is_org = path.ends_with(".org");
            let is_journal = path.starts_with(&journal_prefix) || path.starts_with("journals/");
            match (is_org, is_journal) {
                (true, true) => "* Today\n".to_owned(),
                (true, false) => "* \n".to_owned(),
                (false, true) => "- Today\n".to_owned(),
                (false, false) => "- \n".to_owned(),
            }
        };
        if let Some(root) = read_root {
            match crate::gpui::outliner::DesktopOutlinerState::safe_read_vault_file(
                &root, &rel_path,
            ) {
                Ok(Some(text)) => {
                    self.outliner.load_document_from_disk(rel_path, text, true);
                }
                Ok(None) => {
                    let starter = make_starter(&rel_path);
                    self.outliner
                        .load_document_from_disk(rel_path, starter, false);
                }
                Err(err) => {
                    self.outliner.last_error = Some(err);
                }
            }
        } else {
            let starter = make_starter(&rel_path);
            self.outliner
                .load_document_from_disk(rel_path, starter, false);
        }
        if let Some(target_id) = block_uuid {
            self.outliner.embed_focus_target = Some(target_id.clone());
            if let Some(idx) = self
                .outliner
                .block_tree
                .blocks
                .iter()
                .position(|b| b.explicit_uuid.as_deref() == Some(target_id.as_str()))
            {
                self.outliner.focus_block(idx);
            }
        }
        self.refresh_outliner_live_context();
        self.mark_region_dirty(PartRegion::MainStage);
    }

    /// Resolves a Logseq page slug (or namespace) against `page_list` and disk candidates, then opens it.
    pub fn open_outliner_slug(&mut self, slug: &str, block_uuid: Option<String>) {
        let rel = self.outliner.resolve_slug_rel_path(slug);
        self.open_outliner_page_by_rel_path(rel, block_uuid);
    }

    /// Reloads the active outliner document from disk, clearing conflict banners.
    pub fn reload_active_outliner_document(&mut self) {
        let rel = self.outliner.active_rel_path.clone();
        if rel.is_empty() {
            return;
        }
        self.outliner.conflict_banner = None;
        self.open_outliner_page_by_rel_path(rel, None);
    }

    /// Switches to the Graph tab and runs a Datalog query for `#tag`.
    pub fn run_outliner_tag_query(&mut self, tag: &str) {
        let clean = tag.trim().trim_start_matches('#');
        if clean.is_empty() {
            return;
        }
        self.outliner.active_tab = crate::gpui::outliner::DesktopOutlinerTab::Graph;
        self.outliner.datalog_query_input = format!(":where [?b :block/refs \"{clean}\"]");
        self.request_outliner_datalog_query();
        self.mark_region_dirty(PartRegion::MainStage);
    }

    /// Fires non-blocking graph status, page catalog, backlinks, neighbors, embed, and query RPCs.
    pub fn refresh_outliner_live_context(&mut self) {
        self.request_outliner_graph_status();
        self.request_outliner_page_list();
        self.request_outliner_backlinks();
        self.request_outliner_neighbors();

        let mut refs_to_resolve = Vec::new();
        let mut queries_to_run = Vec::new();
        for block in &self.outliner.block_tree.blocks {
            for span in &block.spans {
                match span {
                    srx_editor::outliner::InlineSpan::BlockRef(u)
                    | srx_editor::outliner::InlineSpan::EmbedBlock(u) => {
                        if refs_to_resolve.len() < 16 {
                            let expr = format!("(({u}))");
                            if !refs_to_resolve.contains(&expr) {
                                refs_to_resolve.push(expr);
                            }
                        }
                    }
                    srx_editor::outliner::InlineSpan::EmbedPage(s) => {
                        if refs_to_resolve.len() < 16 {
                            let expr = format!("[[{s}]]");
                            if !refs_to_resolve.contains(&expr) {
                                refs_to_resolve.push(expr);
                            }
                        }
                    }
                    srx_editor::outliner::InlineSpan::Query(q)
                        if queries_to_run.len() < 8 && !queries_to_run.contains(q) =>
                    {
                        queries_to_run.push(q.clone());
                    }
                    _ => {}
                }
            }
        }
        for expr in refs_to_resolve {
            self.request_outliner_resolve_ref(expr);
        }
        for q in queries_to_run {
            self.request_outliner_flat_query(q);
        }
    }

    /// Submits a CAS `CMD_OUTLINER_PATCH_FILE` save using `persisted_blake3`.
    pub fn request_outliner_save(&mut self) {
        if self.shell.is_kiosk_tv()
            || !self.outliner.dirty
            || self.outliner.save_in_flight
            || self.outliner.auto_save_paused_reason.is_some()
            || self.outliner.conflict_banner.is_some()
        {
            return;
        }
        if matches!(
            srx_policy::SecretMatcher::scan(
                &srx_policy::LinearSecretMatcher::default(),
                self.outliner.source_text.as_bytes(),
            ),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            self.outliner.auto_save_paused_reason =
                Some("Secret detected; auto-save paused until removed.".to_owned());
            return;
        }
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let rel_path = self.outliner.active_rel_path.clone();
        if rel_path.is_empty() {
            return;
        }
        let action = DesktopLiveAction::OutlinerPatchFile(srx_proto::OutlinerPatchFileReq {
            vault_root,
            rel_path,
            expected_blake3: self.outliner.persisted_blake3,
            edits: vec![srx_proto::OutlinerPatchOp {
                start_byte: 0,
                end_byte: self.outliner.persisted_text_len,
                replacement: self.outliner.source_text.clone(),
            }],
        });
        match self.submit_daemon_action(action, None, false) {
            Ok(_) => {
                self.outliner.save_in_flight = true;
            }
            Err(err) => {
                self.outliner.last_error = Some(format!("Outliner save dispatch failed: {err}"));
            }
        }
    }

    /// Dispatches a CAS `CMD_OUTLINER_PATCH_FILE` converting an unlinked mention into `[[target]]`.
    pub fn link_unlinked_outliner_mention(
        &mut self,
        src_rel_path: &str,
        block_idx: usize,
        target: &str,
    ) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        match self
            .outliner
            .build_link_mention_patch(src_rel_path, block_idx, target)
        {
            Ok(req) => {
                let action = DesktopLiveAction::OutlinerPatchFile(req);
                if self.submit_daemon_action(action, None, false).is_ok() {
                    self.status_message = format!("Linked mention in {src_rel_path}");
                    self.request_outliner_backlinks();
                }
            }
            Err(err) => {
                self.outliner.last_error = Some(err);
            }
        }
    }

    /// Dispatches a CAS `CMD_OUTLINER_RENAME_PAGE` for the active non-journal page.
    pub fn rename_active_outliner_page(&mut self, new_title: &str) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        match self.outliner.build_rename_page_req(new_title) {
            Ok(req) => {
                let target = req.new_rel_path.clone();
                let action = DesktopLiveAction::OutlinerRenamePage(req);
                if self.submit_daemon_action(action, None, false).is_ok() {
                    self.status_message = format!("Renaming page to {target}...");
                }
            }
            Err(err) => {
                self.outliner.last_error = Some(err);
            }
        }
    }

    /// Dispatches a CAS `CMD_OUTLINER_DELETE_PAGE` for the active non-journal page.
    pub fn delete_active_outliner_page(&mut self, confirm_title: &str) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        match self.outliner.build_delete_page_req(confirm_title) {
            Ok(req) => {
                let target = req.rel_path.clone();
                let action = DesktopLiveAction::OutlinerDeletePage(req);
                if self.submit_daemon_action(action, None, false).is_ok() {
                    self.status_message = format!("Deleting page {target}...");
                }
            }
            Err(err) => {
                self.outliner.last_error = Some(err);
            }
        }
    }

    /// Flushes a dirty outliner document after 500ms of idle time.
    pub fn maybe_flush_outliner_autosave(&mut self) -> bool {
        if !self.outliner.active
            || !self.outliner.dirty
            || self.outliner.save_in_flight
            || self.outliner.auto_save_paused_reason.is_some()
            || self.outliner.conflict_banner.is_some()
        {
            return false;
        }
        if self
            .outliner
            .last_edit_at
            .is_some_and(|t| t.elapsed() >= std::time::Duration::from_millis(500))
        {
            self.request_outliner_save();
            return self.outliner.save_in_flight;
        }
        false
    }

    pub fn request_outliner_graph_status(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let _ = self.submit_daemon_action(
            DesktopLiveAction::GraphStatus(srx_proto::GraphStatusReq { vault_root }),
            None,
            false,
        );
    }

    pub fn request_outliner_page_list(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let _ = self.submit_daemon_action(
            DesktopLiveAction::GraphPageList(srx_proto::GraphPageListReq {
                vault_root,
                namespace_prefix: None,
                cursor: None,
                limit: 64,
            }),
            None,
            false,
        );
    }

    pub fn request_outliner_backlinks(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let slug = self.outliner.active_slug.clone();
        if slug.is_empty() {
            return;
        }
        let _ = self.submit_daemon_action(
            DesktopLiveAction::GraphBacklinks(srx_proto::GraphBacklinksReq {
                vault_root,
                target_slug: slug,
                include_unlinked: self.outliner.include_unlinked_backlinks,
                cursor: None,
                limit: 50,
            }),
            None,
            false,
        );
    }

    pub fn request_outliner_neighbors(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let center_slug = self.outliner.active_slug.clone();
        if center_slug.is_empty() {
            return;
        }
        let _ = self.submit_daemon_action(
            DesktopLiveAction::GraphNeighbors(srx_proto::GraphNeighborsReq {
                vault_root,
                center_slug,
                depth: 2,
                cursor: None,
                limit: 32,
            }),
            None,
            false,
        );
    }

    pub fn request_outliner_resolve_ref(&mut self, ref_expr: String) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::GraphResolveRef(srx_proto::GraphResolveRefReq {
            vault_root,
            ref_expr: ref_expr.clone(),
            max_depth: 4,
        });
        if self.submit_daemon_action(action, None, false).is_ok() {
            self.outliner.pending_resolve_refs.push_back(ref_expr);
        }
    }

    pub fn request_outliner_flat_query(&mut self, query_expr: String) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::GraphQuery(srx_proto::GraphQueryReq {
            vault_root,
            query_expr: query_expr.clone(),
            cursor: None,
            limit: 24,
        });
        if self.submit_daemon_action(action, None, false).is_ok() {
            self.outliner.pending_query_exprs.push_back(query_expr);
        }
    }

    /// Applies an Outliner graph or patch RPC result onto [`Self::outliner`].
    pub fn apply_outliner_live_result(&mut self, result: DesktopLiveResult) -> bool {
        match result {
            DesktopLiveResult::GraphStatus(resp) => {
                self.outliner.graph_status = Some(resp);
                true
            }
            DesktopLiveResult::GraphBacklinks(resp) => {
                self.outliner.backlinks = resp.hits;
                true
            }
            DesktopLiveResult::GraphNeighbors(resp) => {
                let center = self.outliner.active_slug.clone();
                self.outliner.neighbors =
                    Some(srx_kit::NeighborTreeModel::from_proto(&resp, center, 2));
                true
            }
            DesktopLiveResult::GraphQuery(resp) => {
                let expr = self
                    .outliner
                    .pending_query_exprs
                    .pop_front()
                    .unwrap_or_default();
                self.outliner.cache_query_result(resp.graph_rev, expr, resp);
                true
            }
            DesktopLiveResult::OutlinerPatchFile(resp) => {
                self.outliner.save_in_flight = false;
                if resp.conflict {
                    self.outliner.conflict_banner = resp.diagnostic;
                } else if let Some(diag) = resp.diagnostic {
                    self.outliner.auto_save_paused_reason = Some(diag);
                } else {
                    self.outliner.persisted_blake3 = resp.new_blake3;
                    self.outliner.persisted_text_len = resp.bytes_written;
                    let cur_hash = *blake3::hash(self.outliner.source_text.as_bytes()).as_bytes();
                    if cur_hash == resp.new_blake3 {
                        self.outliner.source_blake3 = resp.new_blake3;
                        self.outliner.dirty = false;
                    }
                    self.outliner.conflict_banner = None;
                    self.outliner.auto_save_paused_reason = None;
                    self.outliner.last_error = None;
                    self.request_outliner_backlinks();
                    self.request_outliner_neighbors();
                    self.request_outliner_page_list();
                }
                true
            }
            DesktopLiveResult::OutlinerRenamePage(resp) => {
                if resp.conflict {
                    self.outliner.conflict_banner = resp.diagnostic;
                } else if let Some(diag) = resp.diagnostic {
                    self.outliner.last_error = Some(diag);
                } else {
                    if let Some(root) = self.outliner.vault_root.clone()
                        && let Ok(Some(text)) =
                            crate::gpui::outliner::DesktopOutlinerState::safe_read_vault_file(
                                &root,
                                &resp.new_rel_path,
                            )
                    {
                        self.outliner
                            .load_document_from_disk(&resp.new_rel_path, &text, true);
                    } else {
                        self.outliner.active_rel_path = resp.new_rel_path.clone();
                        self.outliner.persisted_blake3 = resp.new_blake3;
                        self.outliner.dirty = false;
                    }
                    self.outliner.conflict_banner = None;
                    self.outliner.last_error = None;
                    self.outliner.sync_vault_settings();
                    self.status_message = format!(
                        "Renamed to {} (updated {} backlink file(s))",
                        resp.new_rel_path, resp.updated_files
                    );
                    self.request_outliner_backlinks();
                    self.request_outliner_neighbors();
                    self.request_outliner_page_list();
                }
                true
            }
            DesktopLiveResult::OutlinerDeletePage(resp) => {
                if resp.conflict {
                    self.outliner.conflict_banner = resp.diagnostic;
                } else if let Some(diag) = resp.diagnostic {
                    self.outliner.last_error = Some(diag);
                } else if resp.deleted {
                    self.outliner.active_rel_path.clear();
                    self.outliner.source_text.clear();
                    self.outliner.block_tree = srx_editor::outliner::parse_outliner("", false, "");
                    self.outliner.dirty = false;
                    self.outliner.conflict_banner = None;
                    self.outliner.last_error = None;
                    self.outliner.sync_vault_settings();
                    self.status_message = format!(
                        "Deleted {} ({} broken backlink file(s))",
                        resp.rel_path, resp.broken_backlink_count
                    );
                    self.request_outliner_page_list();
                }
                true
            }
            DesktopLiveResult::GraphPageList(resp) => {
                self.outliner.page_list = resp.pages;
                true
            }
            DesktopLiveResult::GraphResolveRef(resp) => {
                let key = self
                    .outliner
                    .pending_resolve_refs
                    .pop_front()
                    .unwrap_or_default();
                if !key.is_empty()
                    && let Some(target) = resp.target
                {
                    if self.outliner.resolved_embeds.len()
                        >= crate::gpui::outliner::MAX_OUTLINER_EMBED_CACHE
                        && let Some(oldest) = self.outliner.resolved_embeds.keys().next().cloned()
                    {
                        self.outliner.resolved_embeds.remove(&oldest);
                    }
                    self.outliner.resolved_embeds.insert(key, target);
                }
                true
            }
            DesktopLiveResult::GraphReindexPath(_) => true,
            DesktopLiveResult::GraphDatalogQuery(resp) => {
                self.outliner.datalog_last_summary = Some(format!(
                    "{} rows (rev {}, strata {}, joins {}, depth {})",
                    resp.total_count,
                    resp.graph_rev,
                    resp.strata_used,
                    resp.joins_used,
                    resp.recursive_depth
                ));
                self.outliner.datalog_last_rows = resp.rows;
                self.outliner.datalog_last_diagnostic = resp.diagnostic;
                true
            }
            DesktopLiveResult::SrsDueList(resp) => {
                self.outliner.set_srs_due(resp.cards, resp.due_total);
                true
            }
            DesktopLiveResult::SrsRecordReview(resp) => {
                let updated = resp.card;
                if let Some(slot) = self
                    .outliner
                    .srs_due_cards
                    .iter_mut()
                    .find(|c| c.block_id == updated.block_id)
                {
                    *slot = updated.clone();
                }
                self.outliner.srs_last_rating_note = Some(format!(
                    "Synced '{}' ({:?}) — next interval {} d",
                    updated.slug, updated.last_rating, updated.interval_days
                ));
                self.outliner.srs_answer_revealed = false;
                true
            }
            DesktopLiveResult::GraphForceLayout(resp) => {
                self.outliner.set_force_layout(resp);
                true
            }
            DesktopLiveResult::WhiteboardLoad(resp) => {
                self.outliner.active_whiteboard_blake3 = resp.blake3;
                let slug = resp
                    .rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&resp.rel_path)
                    .strip_suffix(".srx-board.yaml")
                    .unwrap_or(&resp.rel_path)
                    .to_owned();
                self.outliner.active_whiteboard_slug = Some(slug.clone());
                if resp.exists {
                    match srx_kit::parse_whiteboard_yaml(&resp.yaml_body) {
                        Ok(doc) => {
                            self.outliner.load_whiteboard(slug, doc);
                            self.outliner.conflict_banner = None;
                        }
                        Err(err) => {
                            self.outliner.conflict_banner = Some(err);
                        }
                    }
                } else {
                    self.outliner.active_whiteboard = None;
                }
                true
            }
            DesktopLiveResult::WhiteboardPatch(resp) => {
                if resp.conflict {
                    self.outliner.conflict_banner = Some(format!(
                        "Whiteboard CAS conflict on {} (reload before saving).",
                        resp.rel_path
                    ));
                } else if resp.secret_blocked {
                    self.outliner.auto_save_paused_reason = Some(format!(
                        "Secret detected in whiteboard {}; save blocked.",
                        resp.rel_path
                    ));
                } else {
                    self.outliner.active_whiteboard_blake3 = resp.new_blake3;
                    self.outliner.conflict_banner = None;
                    self.outliner.auto_save_paused_reason = None;
                }
                true
            }
            DesktopLiveResult::PdfAnnotationList(resp) => {
                self.outliner.active_pdf_blake3 = resp.blake3;
                let stem = resp
                    .rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&resp.rel_path)
                    .strip_suffix(".srx-annot.yaml")
                    .unwrap_or(&resp.rel_path)
                    .to_owned();
                self.outliner.active_pdf_stem = Some(stem.clone());
                if resp.exists {
                    match srx_kit::parse_pdf_annot_yaml(&resp.yaml_body) {
                        Ok(sidecar) => {
                            self.outliner.load_pdf_annotations(stem, sidecar);
                            self.outliner.conflict_banner = None;
                        }
                        Err(err) => {
                            self.outliner.conflict_banner = Some(err);
                        }
                    }
                } else {
                    self.outliner.active_pdf_annots = None;
                }
                true
            }
            DesktopLiveResult::PdfAnnotationUpsert(resp) => {
                if resp.conflict {
                    self.outliner.conflict_banner = Some(format!(
                        "PDF sidecar CAS conflict on {} (reload before saving).",
                        resp.rel_path
                    ));
                } else if resp.secret_blocked {
                    self.outliner.auto_save_paused_reason = Some(format!(
                        "Secret detected in PDF sidecar {}; save blocked.",
                        resp.rel_path
                    ));
                } else {
                    self.outliner.active_pdf_blake3 = resp.new_blake3;
                    self.outliner.conflict_banner = None;
                    self.outliner.auto_save_paused_reason = None;
                }
                true
            }
            _ => false,
        }
    }

    fn outliner_vault_root_string(&self) -> Option<String> {
        self.outliner
            .vault_root
            .as_deref()
            .or(self.workspace.root.as_deref())
            .map(|p| p.display().to_string())
    }

    fn outliner_now_epoch_s() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    /// Requests a bounded Datalog query from `srxd` without blocking the UI thread.
    pub fn request_outliner_datalog_query(&mut self) {
        let query_expr = self.outliner.datalog_query_input.trim().to_owned();
        if query_expr.is_empty() {
            self.outliner.datalog_last_summary =
                Some("Enter a Datalog query expression.".to_owned());
            return;
        }
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::GraphDatalogQuery(srx_proto::GraphDatalogQueryReq {
            vault_root,
            query_expr,
            preset: Some(self.outliner.datalog_preset),
            limit: 50,
            cursor: None,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Requests due `#card` SRS entries from `srxd` without blocking the UI thread.
    pub fn request_outliner_srs_due(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::SrsDueList(srx_proto::SrsDueListReq {
            vault_root,
            now_epoch_s: Self::outliner_now_epoch_s(),
            limit: 50,
            cursor: None,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Submits one SRS rating mutation to `srxd` without blocking the UI thread.
    pub fn request_outliner_srs_review(&mut self, block_id: i64, rating: srx_proto::SrsRating) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::SrsRecordReview(srx_proto::SrsRecordReviewReq {
            vault_root,
            block_id,
            rating,
            now_epoch_s: Self::outliner_now_epoch_s(),
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Requests deterministic force-directed Graph View coordinates from `srxd`.
    pub fn request_outliner_graph_layout(&mut self) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::GraphForceLayout(srx_proto::GraphForceLayoutReq {
            vault_root,
            max_nodes: 128,
            max_edges: 256,
            iterations: 40,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Requests a YAML whiteboard load from `srxd` without blocking the UI thread.
    pub fn request_outliner_whiteboard_load(&mut self, slug: String) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action =
            DesktopLiveAction::WhiteboardLoad(srx_proto::WhiteboardLoadReq { vault_root, slug });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Persists the active YAML whiteboard using CAS `expected_blake3`.
    pub fn request_outliner_whiteboard_save(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let (Some(slug), Some(doc)) = (
            self.outliner.active_whiteboard_slug.clone(),
            self.outliner.active_whiteboard.as_ref(),
        ) else {
            return;
        };
        let yaml_body = match srx_kit::render_whiteboard_yaml(doc) {
            Ok(body) => body,
            Err(err) => {
                self.outliner.conflict_banner = Some(err);
                return;
            }
        };
        let action = DesktopLiveAction::WhiteboardPatch(srx_proto::WhiteboardPatchReq {
            vault_root,
            slug,
            expected_blake3: self.outliner.active_whiteboard_blake3,
            yaml_body,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Requests a read-only PDF annotation sidecar load from `srxd`.
    pub fn request_outliner_pdf_load(&mut self, pdf_stem: String) {
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let action = DesktopLiveAction::PdfAnnotationList(srx_proto::PdfAnnotationListReq {
            vault_root,
            pdf_stem,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    /// Persists the active PDF annotation sidecar using CAS `expected_blake3`.
    pub fn request_outliner_pdf_save(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(vault_root) = self.outliner_vault_root_string() else {
            return;
        };
        let (Some(pdf_stem), Some(sidecar)) = (
            self.outliner.active_pdf_stem.clone(),
            self.outliner.active_pdf_annots.as_ref(),
        ) else {
            return;
        };
        let yaml_body = match srx_kit::render_pdf_annot_yaml(sidecar) {
            Ok(body) => body,
            Err(err) => {
                self.outliner.conflict_banner = Some(err);
                return;
            }
        };
        let action = DesktopLiveAction::PdfAnnotationUpsert(srx_proto::PdfAnnotationUpsertReq {
            vault_root,
            pdf_stem,
            expected_blake3: self.outliner.active_pdf_blake3,
            yaml_body,
        });
        let _ = self.submit_daemon_action(action, None, false);
    }

    pub fn refresh_worker_diagnostics(&mut self) -> Result<(), SurfaceError> {
        let index = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::IndexStatus)?
        {
            DesktopLiveResult::IndexStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let verify = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::VerifyStatus)?
        {
            DesktopLiveResult::VerifyStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let relay = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::RelayStatus)?
        {
            DesktopLiveResult::RelayStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let mcp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpStatus)?
        {
            DesktopLiveResult::McpStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Workers: index={} chunks, verify_found={}, relay_paired={}, mcp={}/{}.",
            index.chunks,
            verify.worker_found,
            relay.paired_devices,
            mcp.healthy_count,
            mcp.server_count
        );
        self.last_index_status = Some(index);
        self.last_verify_status = Some(verify);
        self.last_relay_status = Some(relay);
        self.last_mcp_status = Some(mcp);
        if let Ok(DesktopLiveResult::McpGrantsList(list)) = self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrantsList(McpGrantsListReq::default()))
        {
            self.last_mcp_grants = list.grants.into_iter().map(scrub_mcp_grant_dto).collect();
        }
        if let Ok(DesktopLiveResult::ProtocolSurface(snap)) = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ProtocolSurfaceGet)
        {
            self.protocol_surface = srx_proto::ProtocolSurfaceState::sanitized_from(snap.state);
        }
        Ok(())
    }

    /// Queries the live sanitized protocol surface state from `srxd`.
    pub fn refresh_protocol_surface(
        &mut self,
    ) -> Result<srx_proto::ProtocolSurfaceSnapshotResp, SurfaceError> {
        let mut resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::ProtocolSurfaceGet)?
        {
            DesktopLiveResult::ProtocolSurface(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        resp.state = srx_proto::ProtocolSurfaceState::sanitized_from(resp.state);
        self.protocol_surface = resp.state.clone();
        Ok(resp)
    }

    /// Queries active per-session MCP tool grants via `srxd` (allowed in TV kiosk mode).
    pub fn refresh_mcp_grants(
        &mut self,
        session_id: Option<String>,
        server_id: Option<String>,
    ) -> Result<McpGrantsListResp, SurfaceError> {
        let mut resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrantsList(McpGrantsListReq {
                session_id,
                server_id,
            }))? {
            DesktopLiveResult::McpGrantsList(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        resp.grants = resp.grants.into_iter().map(scrub_mcp_grant_dto).collect();
        self.last_mcp_grants = resp.grants.clone();
        self.status_message = format!("MCP grants loaded: {}.", self.last_mcp_grants.len());
        Ok(resp)
    }

    /// Creates or refreshes an explicit per-session MCP tool grant (blocked in TV kiosk mode).
    pub fn grant_mcp_tool(&mut self, req: McpGrantReq) -> Result<McpGrantDto, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let grant = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrant(req))?
        {
            DesktopLiveResult::McpGrant(g) => scrub_mcp_grant_dto(g),
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let _ = self.refresh_mcp_grants(None, None);
        self.status_message = format!(
            "MCP grant: {}/{} for session={} (max_risk={:?}).",
            grant.server_id, grant.tool_name, grant.session_id, grant.max_risk
        );
        Ok(grant)
    }

    /// Revokes matching per-session MCP tool grants (blocked in TV kiosk mode).
    pub fn revoke_mcp_tool(&mut self, req: McpRevokeReq) -> Result<McpRevokeResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpRevoke(req))?
        {
            DesktopLiveResult::McpRevoke(r) => r,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let _ = self.refresh_mcp_grants(None, None);
        self.status_message = format!(
            "MCP revoke: revoked={} remaining={}.",
            resp.revoked_count, resp.remaining_grants
        );
        Ok(resp)
    }

    /// Calls a granted MCP tool through Cedar policy enforcement (blocked in TV kiosk mode).
    pub fn call_mcp_tool(&mut self, req: McpCallReq) -> Result<McpCallResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpCall(req))?
        {
            DesktopLiveResult::McpCall(r) => scrub_mcp_call_resp(r),
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "MCP call ok={} {}/{} verdict={} redacted={} ({} ms).",
            resp.ok,
            resp.server_id,
            resp.tool_name,
            resp.policy_verdict,
            resp.redacted_secrets,
            resp.elapsed_ms
        );
        self.last_mcp_call = Some(resp.clone());
        Ok(resp)
    }

    /// Runs live pinned stdio MCP handshakes via `srxd` (denied in TV kiosk mode).
    pub fn run_mcp_probe(
        &mut self,
        server_id: Option<String>,
    ) -> Result<McpProbeResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpProbe(McpProbeReq { server_id }))?
        {
            DesktopLiveResult::McpProbe(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "MCP probe: ok={} ({}/{} healthy, {} tools, {} ms)",
            resp.ok, resp.healthy_count, resp.probed_count, resp.total_tools, resp.elapsed_ms
        );
        self.last_mcp_probe = Some(resp.clone());
        self.last_mcp_status = Some(McpStatusResp {
            protocol_version: resp.protocol_version.clone(),
            server_count: u32::try_from(resp.servers.len()).unwrap_or(u32::MAX),
            healthy_count: resp.healthy_count,
            total_tools: resp.total_tools,
            servers: resp.servers.clone(),
            tools: resp.tools.clone(),
            last_diagnostic: Some(resp.summary.clone()),
        });
        Ok(resp)
    }

    /// Runs the read-only `srx-verify` self-test RPC via `srxd`.
    pub fn run_verify_self_test(&mut self) -> Result<VerifySelfTestResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::VerifySelfTest)?
        {
            DesktopLiveResult::VerifySelfTest(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Verify self-test: ok={} ({} ms) {}",
            resp.ok, resp.elapsed_ms, resp.summary
        );
        self.last_verify_self_test = Some(resp.clone());
        Ok(resp)
    }

    /// Runs the read-only `srx-relay` probe RPC via `srxd`.
    pub fn run_relay_probe(&mut self) -> Result<RelayProbeResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::RelayProbe)?
        {
            DesktopLiveResult::RelayProbe(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Relay probe: ok={} tier={:?} {}",
            resp.ok, resp.egress_tier, resp.summary
        );
        self.last_relay_probe = Some(resp.clone());
        Ok(resp)
    }

    /// Loads the live Mermaid `plan/` dependency graph from `srxd` (`CMD_PLAN_GRAPH`).
    pub fn load_plan_graph(&mut self) -> Result<usize, SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanGraph)?;
        match result {
            DesktopLiveResult::PlanGraph(markdown) => {
                let mut board = parse_mermaid_flowchart_to_board(&markdown)?;
                let node_count = board.nodes.len();
                let edge_count = board.edges.len();
                let layout = board.compute_layout(self.plan_direction_lr, &[]);
                let cycles = layout.cycle_edges;
                self.shell.plan_board = board;
                self.plan_mermaid = Some(markdown);
                self.plan_layout = Some(layout);
                let _ = self.load_plan_items();
                self.status_message = if cycles > 0 {
                    format!(
                        "Loaded roadmap: {node_count} nodes, {edge_count} edges, {cycles} cycle(s)."
                    )
                } else {
                    format!("Loaded roadmap: {node_count} nodes, {edge_count} edges.")
                };
                Ok(node_count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Loads structured `plan/tasks/*.md` items from `srxd` (`rpc_kind::PLAN_LIST`).
    pub fn load_plan_items(&mut self) -> Result<usize, SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanList)?;
        match result {
            DesktopLiveResult::PlanList(resp) => {
                let count = resp.items.len();
                self.plan_items = resp.items;
                if self.selected_plan_key.is_none()
                    || !self
                        .plan_items
                        .iter()
                        .any(|i| Some(&i.key) == self.selected_plan_key.as_ref())
                {
                    self.selected_plan_key = self.plan_items.first().map(|i| i.key.clone());
                }
                Ok(count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Selects one plan task key in the Roadmap inspector and loads its Markdown body preview.
    pub fn select_plan_item(&mut self, key: String) {
        self.selected_plan_key = Some(key);
        if self.shell.live_state().connected {
            let _ = self.load_selected_plan_detail();
        }
    }

    /// Loads the selected plan task metadata and redacted Markdown body (`rpc_kind::PLAN_GET`).
    pub fn load_selected_plan_detail(&mut self) -> Result<PlanGetResponse, SurfaceError> {
        let Some(key) = self.selected_plan_key.clone() else {
            return Err(SurfaceError::Platform("no plan task selected".to_owned()));
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanGet(PlanGetRequest { key }))?;
        match result {
            DesktopLiveResult::PlanDetail(detail) => {
                self.selected_plan_detail = Some(detail.clone());
                Ok(detail)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Updates a plan task title, priority, or Markdown body via `rpc_kind::PLAN_MUTATE`.
    pub fn update_plan_task(
        &mut self,
        key: String,
        title: Option<String>,
        priority: Option<String>,
        body_markdown: Option<String>,
    ) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::UpdateTask {
            key,
            title,
            priority,
            body_markdown,
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Updated {} ({} {}).",
                    resp.item.key, resp.item.priority, resp.item.title
                );
                let _ = self.load_plan_graph();
                let _ = self.load_selected_plan_detail();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Deletes an unblocked plan task via `rpc_kind::PLAN_MUTATE` (blocked in TV kiosk mode).
    pub fn delete_plan_task(&mut self, key: String) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::DeleteTask {
            key: key.clone(),
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                if self.selected_plan_key.as_deref() == Some(key.as_str()) {
                    self.selected_plan_key = None;
                    self.selected_plan_detail = None;
                }
                self.status_message = format!("Deleted plan task {}.", resp.item.key);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Creates a new `plan/tasks/<key>.md` task via `rpc_kind::PLAN_MUTATE`.
    pub fn create_plan_task(
        &mut self,
        key: String,
        title: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::CreateTask {
            key,
            title,
            kind: None,
            status: Some("todo".to_owned()),
            priority: Some("p2".to_owned()),
            epic: None,
            depends_on: Vec::new(),
            labels: Vec::new(),
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.selected_plan_key = Some(resp.item.key.clone());
                self.status_message = format!("Created plan task {}.", resp.item.key);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Creates a numbered quick plan task via `rpc_kind::PLAN_MUTATE`.
    pub fn create_quick_plan_task(&mut self) -> Result<PlanListItem, SurfaceError> {
        let n = self.plan_task_counter;
        self.plan_task_counter = self.plan_task_counter.saturating_add(1);
        self.create_plan_task(format!("t-quick-{n}"), format!("Quick task {n}"))
    }

    /// Updates a plan task status via `rpc_kind::PLAN_MUTATE`.
    pub fn set_plan_task_status(
        &mut self,
        key: String,
        status: &str,
    ) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::SetStatus {
            key,
            status: status.to_owned(),
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!("Updated {} -> {}.", resp.item.key, resp.item.status);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Adds a dependency edge (`blocker_key -> key`) via `rpc_kind::PLAN_MUTATE`.
    pub fn add_plan_dependency(
        &mut self,
        key: String,
        blocker_key: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::AddDep {
            key,
            blocker_key,
            expected_blake3_hex: None,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Added dependency on {} ({} total).",
                    resp.item.key,
                    resp.item.depends_on.len()
                );
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Removes a dependency edge (`blocker_key -> key`) via `rpc_kind::PLAN_MUTATE`.
    pub fn remove_plan_dependency(
        &mut self,
        key: String,
        blocker_key: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::RemoveDep {
            key,
            blocker_key,
            expected_blake3_hex: None,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Removed dependency on {} ({} total).",
                    resp.item.key,
                    resp.item.depends_on.len()
                );
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Toggles roadmap DAG flow direction between top-down (`TD`) and left-right (`LR`).
    pub fn toggle_plan_direction(&mut self) -> bool {
        self.plan_direction_lr = !self.plan_direction_lr;
        let layout = self
            .shell
            .plan_board
            .compute_layout(self.plan_direction_lr, &[]);
        self.plan_layout = Some(layout);
        self.status_message = if self.plan_direction_lr {
            "Roadmap layout: LR.".to_owned()
        } else {
            "Roadmap layout: TD.".to_owned()
        };
        self.plan_direction_lr
    }

    /// Hydrates Roam Places, Inbox, Invites, Onboarding, and Plugins from `srxd`.
    pub fn refresh_roam_from_daemon(&mut self) {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let kiosk = self.shell.is_kiosk_tv();
        let bridge = crate::daemon::DesktopDaemonClient::new(dir);
        if let Ok(resp) = bridge.roam_plugin_list() {
            self.roam.plugins = resp.plugins;
        }
        if self.roam.active_doc_resp.is_none()
            && let Ok(doc_resp) = bridge.roam_docs_read(&srx_proto::RoamDocsReq::default())
        {
            self.roam.active_doc_resp = Some(doc_resp);
        }
        if let Ok(resp) = bridge.roam_place_list(&srx_proto::RoamPlaceListReq {
            include_archived: self.roam.show_archived_places,
            include_config_things: self.roam.workspace.show_all_things,
            limit: 100,
        }) {
            self.roam.workspace.places = resp.places;
            self.roam.workspace.things = resp.things;
        }
        if let Ok(items) = bridge.roam_inbox_list() {
            self.roam.workspace.inbox = items;
        }
        if kiosk {
            self.roam.workspace.invites.clear();
        } else if let Ok(resp) = bridge.roam_invite_list() {
            self.roam.workspace.invites = resp.invites;
        }
        if !kiosk
            && let Ok(onb) = bridge.roam_onboarding_sync(&srx_proto::RoamOnboardingDto {
                profile_id: "default".to_owned(),
                ..srx_proto::RoamOnboardingDto::default()
            })
        {
            self.roam.workspace.onboarding = onb;
        }
        let active_sid = self
            .oc
            .active_session_id
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if let Ok(info) = bridge.roam_steps_info(&srx_proto::RoamStepsInfoReq {
            session_id: active_sid.clone(),
        }) {
            self.roam.steps_info = Some(info);
        }
        if let Ok(ops) = bridge.roam_canvas_op(&srx_proto::RoamCanvasOpReq {
            place_id: self.roam.workspace.active_place_id.clone(),
            author_id: "desktop".to_owned(),
            action: "list".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: String::new(),
            is_tv_kiosk: kiosk,
        }) {
            self.roam.canvas_ops = ops;
        }
        if let Ok(resp) = bridge.roam_presence_sync(&srx_proto::RoamPresenceSyncReq {
            session_id: active_sid,
            member: None,
        }) {
            self.roam.workspace.presence = resp.members;
        }
    }

    /// Cycles the Roam chat mode (`Auto -> People -> Agent -> Auto`) and persists to `srxd`.
    pub fn roam_cycle_chat_mode(&mut self) -> Result<srx_proto::RoamChatMode, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let next = self
            .roam
            .cycle_chat_mode()
            .map_err(SurfaceError::Platform)?;
        let mode_str = match next {
            srx_proto::RoamChatMode::People => "people",
            srx_proto::RoamChatMode::Agent => "agent",
            srx_proto::RoamChatMode::Auto => "auto",
        };
        self.settings_desk.model.roam_chat_mode_default = mode_str.to_owned();
        self.persist_settings_to_daemon();
        self.status_message = format!("Roam chat mode: {mode_str}.");
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(next)
    }

    /// Creates a new Roam Place from `self.roam.place_draft` and selects it.
    pub fn roam_submit_place_draft(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let title = self.roam.place_draft.trim().to_owned();
        if title.is_empty() {
            return Err(SurfaceError::Platform(
                "Place title must not be empty.".to_owned(),
            ));
        }
        let place_id = crate::gpui::plugins::next_roam_desk_id("place-desk");
        let dto = srx_proto::RoamPlaceDto {
            place_id: place_id.clone(),
            parent_id: Some(self.roam.workspace.active_place_id.clone()),
            kind: srx_proto::RoamPlaceKind::Project,
            title: title.clone(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        };
        let saved = if let Some(dir) = self.shell.daemon_state_dir() {
            let p = crate::daemon::DesktopDaemonClient::new(dir).roam_place_upsert(&dto)?;
            self.refresh_roam_from_daemon();
            p
        } else {
            self.roam.workspace.places.push(dto.clone());
            dto
        };
        self.roam.select_place(&saved.place_id);
        self.roam.place_draft.clear();
        if self.active_input == InputTarget::RoamPlaceDraft {
            self.active_input = InputTarget::None;
        }
        self.status_message = format!("Created place {} ({}).", saved.place_id, saved.title);
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(saved.place_id)
    }

    /// Creates a new Roam Thing in the active Place from `self.roam.thing_draft`.
    pub fn roam_submit_thing_draft(
        &mut self,
        kind: srx_proto::RoamThingKind,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let title = self.roam.thing_draft.trim().to_owned();
        if title.is_empty() {
            return Err(SurfaceError::Platform(
                "Thing title must not be empty.".to_owned(),
            ));
        }
        let prefix = if kind == srx_proto::RoamThingKind::Widget {
            "widget-desk"
        } else {
            "thing-desk"
        };
        let payload_json = if kind == srx_proto::RoamThingKind::Instructions {
            serde_json::json!({ "body": title }).to_string()
        } else {
            "{}".to_owned()
        };
        let dto = srx_proto::RoamThingDto {
            thing_id: crate::gpui::plugins::next_roam_desk_id(prefix),
            place_id: self.roam.workspace.active_place_id.clone(),
            kind,
            inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
            title,
            payload_json,
            updated_ns: 0,
        };
        let saved = if let Some(dir) = self.shell.daemon_state_dir() {
            let t = crate::daemon::DesktopDaemonClient::new(dir).roam_thing_upsert(&dto)?;
            self.refresh_roam_from_daemon();
            t
        } else {
            self.roam.workspace.things.push(dto.clone());
            dto
        };
        self.roam.thing_draft.clear();
        if self.active_input == InputTarget::RoamThingDraft {
            self.active_input = InputTarget::None;
        }
        self.status_message = format!("Created thing {} ({}).", saved.thing_id, saved.title);
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(saved.thing_id)
    }

    /// Searches scrubbed committed Roam messages using `self.roam.search_query`.
    pub fn roam_submit_search_query(&mut self) -> Result<usize, SurfaceError> {
        let query = self.roam.search_query.trim().to_owned();
        if query.is_empty() {
            self.roam.search_hits.clear();
            self.status_message = "Cleared Roam search results.".to_owned();
            return Ok(0);
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let place_id = if self.roam.workspace.active_place_id == "global" {
                None
            } else {
                Some(self.roam.workspace.active_place_id.clone())
            };
            let resp = crate::daemon::DesktopDaemonClient::new(dir).roam_search_messages(
                &srx_proto::RoamSearchMessagesReq {
                    query,
                    place_id,
                    limit: 12,
                },
            )?;
            let count = resp.hits.len();
            self.roam.search_hits = resp.hits;
            self.status_message = format!("Roam search found {count} hit(s).");
            self.mark_region_dirty(PartRegion::WorkspaceRail);
            Ok(count)
        } else {
            let lower = query.to_ascii_lowercase();
            let count = self
                .roam
                .workspace
                .things
                .iter()
                .filter(|t| t.title.to_ascii_lowercase().contains(&lower))
                .count();
            self.status_message = format!("Offline Roam search matched {count} local thing(s).");
            Ok(count)
        }
    }

    /// Triggers a secret-scrubbed Roam handoff reset from `self.roam.handoff_draft`.
    pub fn roam_submit_handoff_draft(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let summary = self.roam.handoff_draft.trim().to_owned();
        if summary.is_empty() {
            return Err(SurfaceError::Platform(
                "Handoff summary must not be empty.".to_owned(),
            ));
        }
        let session_id = self
            .oc
            .active_session_id
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if let Some(dir) = self.shell.daemon_state_dir() {
            let resp = crate::daemon::DesktopDaemonClient::new(dir).roam_handoff_reset(
                &srx_proto::RoamHandoffResetReq {
                    session_id,
                    summary,
                    is_tv_kiosk: false,
                },
            )?;
            self.refresh_roam_from_daemon();
            self.status_message = format!(
                "Handoff saved ({} B, redacted={}).",
                resp.scrubbed_bytes, resp.secrets_redacted
            );
        } else {
            self.status_message = "Handoff queued locally (no daemon connected).".to_owned();
        }
        self.roam.handoff_draft.clear();
        if self.active_input == InputTarget::RoamHandoffDraft {
            self.active_input = InputTarget::None;
        }
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Opens the interactive Desktop GPUI Roam main stage on `panel` and refreshes from `srxd`.
    pub fn roam_open_stage_panel(&mut self, panel: crate::roam::RoamStagePanel) {
        self.roam.stage_panel = panel;
        match panel {
            crate::roam::RoamStagePanel::Home => {
                self.roam.main_app = crate::roam::RoamMainApp::Home;
                self.roam.workspace.active_app = "home".to_owned();
            }
            crate::roam::RoamStagePanel::Canvas => {
                self.roam.main_app = crate::roam::RoamMainApp::Canvas;
                self.roam.workspace.active_app = "canvas".to_owned();
            }
            crate::roam::RoamStagePanel::Widgets => {
                self.roam.main_app = crate::roam::RoamMainApp::Widgets;
                self.roam.workspace.active_app = "widgets".to_owned();
            }
            _ => {}
        }
        self.open_stage_overlay(crate::gpui::state::MainStageOverlay::Roam);
        self.refresh_roam_from_daemon();
        self.status_message = format!("Roam: {}.", panel.label());
    }

    /// Switches Roam to the live Coding Thread workbench and closes the Roam stage overlay.
    pub fn roam_open_coding_workbench(&mut self) {
        self.roam.main_app = crate::roam::RoamMainApp::Coding;
        self.roam.workspace.active_app = "coding".to_owned();
        if self.active_stage_overlay == Some(crate::gpui::state::MainStageOverlay::Roam) {
            self.close_stage_overlay();
        }
        self.status_message = "Roam app: Coding.".to_owned();
    }

    /// Appends a Collaborative Canvas op from `self.roam.canvas_draft` on the active Place.
    pub fn roam_submit_canvas_draft(&mut self) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let text = self.roam.canvas_draft.trim().to_owned();
        if text.is_empty() {
            return Err(SurfaceError::Platform(
                "Canvas note must not be empty.".to_owned(),
            ));
        }
        let place_id = self.roam.workspace.active_place_id.clone();
        let tool = self.roam.canvas_tool;
        let payload_json = serde_json::json!({ "text": text }).to_string();
        let count = if let Some(dir) = self.shell.daemon_state_dir() {
            let ops = crate::daemon::DesktopDaemonClient::new(dir).roam_canvas_op(
                &srx_proto::RoamCanvasOpReq {
                    place_id,
                    author_id: "desktop".to_owned(),
                    action: "append".to_owned(),
                    tool,
                    payload_json,
                    is_tv_kiosk: false,
                },
            )?;
            let n = ops.len();
            self.roam.canvas_ops = ops;
            n
        } else {
            let op_id = format!("op-local-{}", self.roam.canvas_ops.len() + 1);
            self.roam.canvas_ops.push(srx_proto::RoamCanvasOpDto {
                op_id,
                place_id,
                author_id: "desktop".to_owned(),
                tool,
                payload_json,
                undone: false,
                created_ns: 0,
            });
            self.roam.canvas_ops.len()
        };
        self.roam.canvas_draft.clear();
        if self.active_input == InputTarget::RoamCanvasDraft {
            self.active_input = InputTarget::None;
        }
        self.status_message = format!("Canvas updated ({count} op(s)).");
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(count)
    }

    /// Undoes the latest Collaborative Canvas op on the active Place.
    pub fn roam_undo_canvas_live(&mut self) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let place_id = self.roam.workspace.active_place_id.clone();
        let count = if let Some(dir) = self.shell.daemon_state_dir() {
            let ops = crate::daemon::DesktopDaemonClient::new(dir).roam_canvas_op(
                &srx_proto::RoamCanvasOpReq {
                    place_id,
                    author_id: "desktop".to_owned(),
                    action: "undo".to_owned(),
                    tool: srx_proto::RoamCanvasTool::Text,
                    payload_json: String::new(),
                    is_tv_kiosk: false,
                },
            )?;
            let n = ops.len();
            self.roam.canvas_ops = ops;
            n
        } else {
            self.roam.canvas_ops.pop();
            self.roam.canvas_ops.len()
        };
        self.status_message = format!("Canvas undo ({count} op(s) remaining).");
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(count)
    }

    /// Approves or declines a Unified Request Inbox item.
    pub fn roam_respond_inbox_live(
        &mut self,
        request_id: &str,
        decision: &str,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let item = crate::daemon::DesktopDaemonClient::new(dir).roam_inbox_respond(
                &srx_proto::RoamInboxRespondReq {
                    request_id: request_id.to_owned(),
                    decision: decision.to_owned(),
                    is_tv_kiosk: false,
                    ..srx_proto::RoamInboxRespondReq::default()
                },
            )?;
            if let Some(existing) = self
                .roam
                .workspace
                .inbox
                .iter_mut()
                .find(|i| i.request_id == item.request_id)
            {
                *existing = item.clone();
            }
            self.status_message = format!("Inbox {}: {}.", item.request_id, item.status);
        } else if let Some(existing) = self
            .roam
            .workspace
            .inbox
            .iter_mut()
            .find(|i| i.request_id == request_id)
        {
            existing.status = decision.to_owned();
            self.status_message = format!("Inbox {request_id}: {decision}.");
        }
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Enables or disables one Roam plugin (refusing required plugins when turning off).
    pub fn roam_toggle_plugin_live(
        &mut self,
        name: &str,
        enabled: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !enabled
            && self
                .roam
                .plugins
                .iter()
                .any(|p| p.name == name && p.required)
        {
            return Err(SurfaceError::Platform(format!(
                "Required plugin '{name}' cannot be disabled."
            )));
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let bridge = crate::daemon::DesktopDaemonClient::new(dir);
            let resp = bridge.roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: name.to_owned(),
                enabled,
                is_tv_kiosk: false,
            })?;
            if let Ok(list) = bridge.roam_plugin_list() {
                self.roam.plugins = list.plugins;
            }
            self.status_message = format!("Plugin {} enabled={}.", resp.name, resp.enabled);
        } else if let Some(row) = self.roam.plugins.iter_mut().find(|p| p.name == name) {
            row.enabled = enabled;
            row.verdict = if enabled {
                srx_proto::RoamPluginVerdict::Active
            } else {
                srx_proto::RoamPluginVerdict::Off
            };
            self.status_message = format!("Plugin {name} enabled={enabled}.");
        }
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Reloads Roam plugins from disk and refreshes the Desktop plugin table.
    pub fn roam_apply_plugins_live(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let msg = if let Some(dir) = self.shell.daemon_state_dir() {
            let bridge = crate::daemon::DesktopDaemonClient::new(dir);
            let resp = bridge.roam_plugin_apply()?;
            if let Ok(list) = bridge.roam_plugin_list() {
                self.roam.plugins = list.plugins;
            }
            format!(
                "Plugins applied: {} active, {} off, {} shadowed, {} refused.",
                resp.active_count, resp.off_count, resp.shadowed_count, resp.refused_count
            )
        } else {
            "Plugins apply skipped (no daemon connected).".to_owned()
        };
        self.status_message = msg.clone();
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(msg)
    }

    /// Loads one Roam built-in or plugin document (or index when `doc` is `None`).
    pub fn roam_load_doc_live(&mut self, doc: Option<String>, outline: bool) {
        self.roam.active_doc_id = doc.clone();
        self.roam.active_doc_outline = outline;
        if let Some(dir) = self.shell.daemon_state_dir()
            && let Ok(resp) = crate::daemon::DesktopDaemonClient::new(dir).roam_docs_read(
                &srx_proto::RoamDocsReq {
                    doc,
                    outline,
                    section: None,
                },
            )
        {
            self.roam.active_doc_resp = Some(resp);
        }
        self.mark_region_dirty(PartRegion::MainStage);
    }

    /// Creates a scoped participant invite link for the active Place.
    pub fn roam_create_invite_live(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let place_id = self.roam.workspace.active_place_id.clone();
        let slug = if let Some(dir) = self.shell.daemon_state_dir() {
            let inv = crate::daemon::DesktopDaemonClient::new(dir).roam_invite_create(
                &srx_proto::RoamInviteCreateReq {
                    scope_place_id: place_id,
                    scope_thing_id: None,
                    role: srx_proto::RoamRole::Participant,
                    max_uses: 5,
                    ttl_secs: 3600,
                    is_tv_kiosk: false,
                },
            )?;
            let s = inv.slug.clone();
            self.roam.workspace.invites.insert(0, inv);
            s
        } else {
            let id = crate::gpui::plugins::next_roam_desk_id("inv-desk");
            let slug = format!("s-{}", id.trim_start_matches("inv-desk-"));
            self.roam
                .workspace
                .invites
                .insert(
                    0,
                    srx_proto::RoamInviteDto {
                        invite_id: id,
                        slug: slug.clone(),
                        scope_place_id: place_id,
                        scope_thing_id: None,
                        role: srx_proto::RoamRole::Participant,
                        max_uses: 5,
                        used_count: 0,
                        expires_ns: 0,
                        revoked_ns: None,
                    },
                );
            slug
        };
        self.status_message = format!("Created invite /r/{slug}.");
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(slug)
    }

    /// Redeems an invite slug for `self.roam.principal_draft`.
    pub fn roam_redeem_invite_live(&mut self, slug: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let principal = self.roam.principal_draft.trim().to_owned();
        if principal.is_empty() {
            return Err(SurfaceError::Platform(
                "Principal ID must not be empty.".to_owned(),
            ));
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let bridge = crate::daemon::DesktopDaemonClient::new(dir);
            let resp = bridge.roam_role_set(&srx_proto::RoamRoleSetReq {
                principal_id: principal.clone(),
                principal_kind: "person".to_owned(),
                invite_slug: Some(slug.to_owned()),
                ..srx_proto::RoamRoleSetReq::default()
            })?;
            if let Ok(list) = bridge.roam_invite_list() {
                self.roam.workspace.invites = list.invites;
            }
            self.status_message = format!(
                "Redeemed /r/{slug} for {} ({:?}).",
                resp.principal_id, resp.role
            );
        } else if let Some(inv) = self
            .roam
            .workspace
            .invites
            .iter_mut()
            .find(|i| i.slug == slug)
        {
            inv.used_count = inv.used_count.saturating_add(1);
            self.status_message = format!("Redeemed /r/{slug} for {principal}.");
        }
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Revokes an invite link by `invite_id`.
    pub fn roam_revoke_invite_live(&mut self, invite_id: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let _ = crate::daemon::DesktopDaemonClient::new(dir).roam_invite_revoke(
                &srx_proto::RoamInviteRevokeReq {
                    invite_id: invite_id.to_owned(),
                    is_tv_kiosk: false,
                },
            )?;
        }
        if let Some(inv) = self
            .roam
            .workspace
            .invites
            .iter_mut()
            .find(|i| i.invite_id == invite_id)
        {
            inv.revoked_ns = Some(1);
        }
        self.status_message = format!("Revoked invite {invite_id}.");
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Grants `Editor` role on the active Place to `self.roam.principal_draft`.
    pub fn roam_set_editor_role_live(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let principal = self.roam.principal_draft.trim().to_owned();
        if principal.is_empty() {
            return Err(SurfaceError::Platform(
                "Principal ID must not be empty.".to_owned(),
            ));
        }
        let place_id = self.roam.workspace.active_place_id.clone();
        if let Some(dir) = self.shell.daemon_state_dir() {
            let resp = crate::daemon::DesktopDaemonClient::new(dir).roam_role_set(
                &srx_proto::RoamRoleSetReq {
                    place_id,
                    principal_id: principal.clone(),
                    principal_kind: "person".to_owned(),
                    role: srx_proto::RoamRole::Editor,
                    is_tv_kiosk: false,
                    ..srx_proto::RoamRoleSetReq::default()
                },
            )?;
            self.status_message = format!(
                "Set role {:?} for {} on {}.",
                resp.role, resp.principal_id, resp.place_id
            );
        } else {
            self.status_message = format!("Set Editor for {principal} on {place_id} (offline).");
        }
        self.roam.principal_draft.clear();
        if self.active_input == InputTarget::RoamPrincipalDraft {
            self.active_input = InputTarget::None;
        }
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Marks the current `Craft Your Sharbh` onboarding step complete and persists to `srxd`.
    pub fn roam_complete_onboarding_step_live(&mut self) -> Result<u8, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let step = self.roam.workspace.onboarding.current_step.min(11);
        self.roam.workspace.complete_onboarding_step(step);
        if let Some(dir) = self.shell.daemon_state_dir() {
            let req = self.roam.workspace.onboarding.clone();
            if let Ok(dto) =
                crate::daemon::DesktopDaemonClient::new(dir).roam_onboarding_sync(&req)
            {
                self.roam.workspace.onboarding = dto;
            }
        }
        let pct = self.roam.workspace.onboarding_percent();
        self.status_message = format!("Onboarding progress: {pct}%.");
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(pct)
    }

    /// Resets the `Craft Your Sharbh` onboarding checklist and persists to `srxd`.
    pub fn roam_reset_onboarding_live(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.roam.workspace.onboarding.completed_mask = 0;
        self.roam.workspace.onboarding.current_step = 0;
        self.roam.workspace.onboarding.dismissed = false;
        if let Some(dir) = self.shell.daemon_state_dir() {
            let req = srx_proto::RoamOnboardingDto {
                profile_id: "default".to_owned(),
                reset: true,
                ..srx_proto::RoamOnboardingDto::default()
            };
            if let Ok(dto) =
                crate::daemon::DesktopDaemonClient::new(dir).roam_onboarding_sync(&req)
            {
                self.roam.workspace.onboarding = dto;
            }
        }
        self.status_message = "Onboarding reset.".to_owned();
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(())
    }

    /// Toggles an optional Roam plugin in memory and persists to `srxd` when connected.
    pub fn toggle_roam_plugin_live(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        if self.shell.is_kiosk_tv() {
            return Err("TV kiosk mode is strictly read-only.".to_owned());
        }
        self.roam.toggle_plugin(name, enabled)?;
        if let Some(dir) = self.shell.daemon_state_dir() {
            let bridge = crate::daemon::DesktopDaemonClient::new(dir);
            if let Err(err) = bridge.roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: name.to_owned(),
                enabled,
                is_tv_kiosk: false,
            }) {
                let _ = self.roam.toggle_plugin(name, !enabled);
                self.status_message = format!("Roam plugin update failed: {err}");
                return Err(err.to_string());
            }
        }
        self.status_message = format!(
            "Roam plugin {name} {}.",
            if enabled { "enabled" } else { "disabled" }
        );
        Ok(())
    }
}
