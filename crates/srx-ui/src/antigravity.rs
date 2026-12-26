//! Antigravity ADE workbench state, Auxiliary Pane, Chat/Schedule/Plugins/Browser/Settings
//! views, and native IDE overlay integrations for `srx-ui` (zero `libwebkit`/`WebView2` linkage).

use srx_editor::{
    CodeLensItem, DiagnosticAutoFixPlan, EditorDiagnostic, FileTurnCheckpoint, IdeCompletionState,
    InlineCommandSession, InlineDiffOverlay, build_diagnostic_autofix, extract_code_lenses,
};
use srx_kit::{
    AccessPolicyMode, AuxPaneTab, ChatComposerState, ChatMode, MediaAttachment, PermissionPreset,
    SettingsSection, ThreadCardKind, WorkspaceSettingsModel,
};
use srx_policy::hub::sha256_hex_lower;
use srx_proto::{
    AntigravitySettingsDto, AntigravitySettingsUpdateReq, BrowserElementRefDto, ChangeId,
    CustomizationListResp, LearnDraftResp, ScheduleRecord, SubagentDto, ThreadCheckpointRecord,
    ThreadQueueItem, ThreadRecord, UsageSummaryResp, WorktreePrDraftResp,
};
use std::path::{Component, Path};

/// Maximum attachment byte size accepted by desktop `/attach` (`10 MiB`).
const MAX_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum number of attachments queued in one chat composer draft.
const MAX_CHAT_ATTACHMENTS: usize = 16;

fn is_bidi_or_invisible(c: char) -> bool {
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
/// Cycling list of model identifiers shown in the desktop chat header.
const MODEL_CYCLE: &[&str] = &[
    "local-default",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-4-hydrogen",
];
/// Cycling list of thinking levels shown in the desktop chat header.
const THINKING_CYCLE: &[&str] = &["low", "medium", "high", "xhigh"];

/// Interactive single- or multi-select question card rendered inline inside Chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingQuestionCard {
    pub question: String,
    pub options: Vec<String>,
    pub is_multi_select: bool,
    pub selected: Vec<usize>,
}

const MAX_CHAT_HISTORY: usize = 128;
const MAX_BTW_HISTORY: usize = 64;
const MAX_BROWSER_LOGS: usize = 64;
const MAX_PROVENANCE_ENTRIES: usize = 512;
const MAX_THREAD_FORKS: usize = 64;

/// Structured card rendered inside the `ThreadFirst` Mission-Control stage (`design/workbench.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCard {
    pub turn_id: u64,
    pub kind: ThreadCardKind,
    pub title: String,
    pub body: String,
    pub worktree_id: Option<String>,
    pub change_ids: Vec<ChangeId>,
    pub forked_from_turn: Option<u64>,
}

/// Maps a rebase-stable [`ChangeId`] back to its originating prompt turn (`Agent Blame`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeProvenance {
    pub change_id: ChangeId,
    pub turn_id: u64,
    pub prompt_title: String,
    pub worktree_id: Option<String>,
}

/// Metadata recorded when a user forks a thread at a prior turn into a worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadForkRecord {
    pub fork_id: u64,
    pub source_turn_id: u64,
    pub target_worktree_id: Option<String>,
    pub target_label: String,
    pub preserved_cards: usize,
}

/// Formats the first 3 bytes of a [`ChangeId`] as 6 lowercase hex characters.
#[must_use]
pub fn format_short_change_id(id: &ChangeId) -> String {
    format!("{:02x}{:02x}{:02x}", id.0[0], id.0[1], id.0[2])
}

/// Shared Antigravity ADE + IDE state held by [`SharbhDesktopView`](crate::gpui_app::SharbhDesktopView).
#[derive(Debug, Clone)]
pub struct AntigravityDeskState {
    pub chat_composer: ChatComposerState,
    pub chat_messages: Vec<String>,
    pub thread_cards: Vec<ThreadCard>,
    pub selected_turn_id: Option<u64>,
    pub provenance: Vec<ChangeProvenance>,
    pub thread_forks: Vec<ThreadForkRecord>,
    next_turn_id: u64,
    next_fork_id: u64,
    pub btw_drawer: Vec<String>,
    pub btw_drawer_open: bool,
    pub aux_pane_open: bool,
    pub aux_tab: AuxPaneTab,
    pub settings_model: WorkspaceSettingsModel,
    pub settings_section: SettingsSection,
    pub settings_search: String,
    pub settings_project_scoped: bool,
    pub settings_compact_width: bool,
    pub settings_run_in_background: bool,
    pub settings_auto_check_updates: bool,
    pub usage: Option<UsageSummaryResp>,
    pub schedules: Vec<ScheduleRecord>,
    pub schedule_cron: String,
    pub schedule_prompt: String,
    pub customizations: CustomizationListResp,
    pub subagents: Vec<SubagentDto>,
    pub pending_learn: Option<LearnDraftResp>,
    pub pending_question: Option<PendingQuestionCard>,
    pub plugins_marketplace_view: bool,
    pub browser_url: String,
    pub browser_refs: Vec<BrowserElementRefDto>,
    pub browser_logs: Vec<String>,
    pub browser_status: String,
    pub ide_completion: IdeCompletionState,
    pub inline_command: Option<InlineCommandSession>,
    pub inline_cmd_prompt: String,
    pub last_inline_checkpoint: Option<FileTurnCheckpoint>,
    pub inline_diff: Option<InlineDiffOverlay>,
    pub diagnostics: Vec<EditorDiagnostic>,
    pub code_lenses: Vec<CodeLensItem>,
    pub threads: Vec<ThreadRecord>,
    pub active_thread_id: Option<String>,
    pub thread_provider_filter: String,
    pub thread_queue: Vec<ThreadQueueItem>,
    pub thread_checkpoints: Vec<ThreadCheckpointRecord>,
    pub last_pr_draft: Option<WorktreePrDraftResp>,
}

impl Default for AntigravityDeskState {
    fn default() -> Self {
        Self {
            chat_composer: ChatComposerState::default(),
            chat_messages: vec![
                "Sharbh ADE ready. Use / for commands or @ for context.".to_owned(),
            ],
            thread_cards: vec![ThreadCard {
                turn_id: 1,
                kind: ThreadCardKind::Handoff,
                title: "Sharbh ADE Ready".to_owned(),
                body: "Use / for commands or @ for context.".to_owned(),
                worktree_id: None,
                change_ids: Vec::new(),
                forked_from_turn: None,
            }],
            selected_turn_id: None,
            provenance: Vec::new(),
            thread_forks: Vec::new(),
            next_turn_id: 2,
            next_fork_id: 1,
            btw_drawer: Vec::new(),
            btw_drawer_open: false,
            aux_pane_open: false,
            aux_tab: AuxPaneTab::Subagents,
            settings_model: WorkspaceSettingsModel::default(),
            settings_section: SettingsSection::Preferences,
            settings_search: String::new(),
            settings_project_scoped: false,
            settings_compact_width: false,
            settings_run_in_background: false,
            settings_auto_check_updates: false,
            usage: None,
            schedules: Vec::new(),
            schedule_cron: "0 * * * *".to_owned(),
            schedule_prompt: String::new(),
            customizations: CustomizationListResp::default(),
            subagents: Vec::new(),
            pending_learn: None,
            pending_question: None,
            plugins_marketplace_view: false,
            browser_url: String::new(),
            browser_refs: Vec::new(),
            browser_logs: Vec::new(),
            browser_status:
                "No active URL; loopback <branch>-<hash>.localhost or OS browser handoff".to_owned(),
            ide_completion: IdeCompletionState::new(),
            inline_command: None,
            inline_cmd_prompt: String::new(),
            last_inline_checkpoint: None,
            inline_diff: None,
            diagnostics: Vec::new(),
            code_lenses: Vec::new(),
            threads: Vec::new(),
            active_thread_id: None,
            thread_provider_filter: "all".to_owned(),
            thread_queue: Vec::new(),
            thread_checkpoints: Vec::new(),
            last_pr_draft: None,
        }
    }
}

impl AntigravityDeskState {
    /// Builder helper setting initial `aux_pane_open` state.
    #[must_use]
    pub const fn with_aux_pane(mut self, open: bool) -> Self {
        self.aux_pane_open = open;
        self
    }

    /// Refreshes inline code lenses from the active buffer text and extension.
    pub fn refresh_code_lenses(&mut self, text: &str, ext: &str) {
        self.code_lenses = extract_code_lenses(text, ext);
    }

    /// Toggles the collapsible right-hand auxiliary pane.
    pub fn toggle_aux_pane(&mut self) -> bool {
        self.aux_pane_open = !self.aux_pane_open;
        self.aux_pane_open
    }

    /// Returns filtered settings entries matching `self.settings_search`.
    pub fn filtered_settings(&self) -> Vec<(SettingsSection, &'static str, String)> {
        self.settings_model.search_settings(&self.settings_search)
    }

    /// Appends a bounded message to the main chat transcript.
    pub fn push_chat(&mut self, line: impl Into<String>) {
        self.chat_messages.push(line.into());
        if self.chat_messages.len() > MAX_CHAT_HISTORY {
            let excess = self.chat_messages.len() - MAX_CHAT_HISTORY;
            self.chat_messages.drain(0..excess);
        }
    }

    /// Appends a bounded read-only side question to the `/btw` drawer.
    pub fn push_btw(&mut self, line: impl Into<String>) {
        self.btw_drawer.push(line.into());
        if self.btw_drawer.len() > MAX_BTW_HISTORY {
            let excess = self.btw_drawer.len() - MAX_BTW_HISTORY;
            self.btw_drawer.drain(0..excess);
        }
    }

    /// Appends a bounded browser console or network log line.
    pub fn push_browser_log(&mut self, line: impl Into<String>) {
        self.browser_logs.push(line.into());
        if self.browser_logs.len() > MAX_BROWSER_LOGS {
            let excess = self.browser_logs.len() - MAX_BROWSER_LOGS;
            self.browser_logs.drain(0..excess);
        }
    }

    /// Cycles the composer mode (`Agent -> Plan -> Fast -> Agent`).
    pub fn cycle_chat_mode(&mut self) -> ChatMode {
        let next = match self.chat_composer.active_mode {
            ChatMode::Agent => ChatMode::Plan,
            ChatMode::Plan => ChatMode::Fast,
            ChatMode::Fast => ChatMode::Agent,
        };
        self.chat_composer.active_mode = next;
        next
    }

    /// Appends a bounded typed card to `thread_cards` and returns its assigned `turn_id`.
    pub fn push_thread_card(
        &mut self,
        kind: ThreadCardKind,
        title: impl Into<String>,
        body: impl Into<String>,
        worktree_id: Option<String>,
        change_ids: Vec<ChangeId>,
    ) -> u64 {
        let turn_id = self.next_turn_id;
        self.next_turn_id = self.next_turn_id.saturating_add(1);
        self.thread_cards.push(ThreadCard {
            turn_id,
            kind,
            title: title.into(),
            body: body.into(),
            worktree_id,
            change_ids,
            forked_from_turn: None,
        });
        if self.thread_cards.len() > MAX_CHAT_HISTORY {
            let excess = self.thread_cards.len() - MAX_CHAT_HISTORY;
            self.thread_cards.drain(0..excess);
        }
        turn_id
    }

    /// Returns `(turn_id, title)` for the most recent `Prompt` card in `thread_cards`.
    #[must_use]
    pub fn latest_prompt_turn(&self) -> Option<(u64, String)> {
        self.thread_cards
            .iter()
            .rev()
            .find(|c| c.kind == ThreadCardKind::Prompt)
            .map(|c| (c.turn_id, c.title.clone()))
    }

    /// Links a rebase-stable [`ChangeId`] to an originating prompt turn (`Agent Blame`).
    pub fn record_provenance(
        &mut self,
        change_id: ChangeId,
        turn_id: u64,
        prompt_title: impl Into<String>,
        worktree_id: Option<String>,
    ) {
        let prompt_title = prompt_title.into();
        if let Some(existing) = self
            .provenance
            .iter_mut()
            .find(|p| p.change_id == change_id)
        {
            existing.turn_id = turn_id;
            existing.prompt_title = prompt_title;
            existing.worktree_id = worktree_id;
        } else {
            self.provenance.push(ChangeProvenance {
                change_id,
                turn_id,
                prompt_title,
                worktree_id,
            });
            if self.provenance.len() > MAX_PROVENANCE_ENTRIES {
                let excess = self.provenance.len() - MAX_PROVENANCE_ENTRIES;
                self.provenance.drain(0..excess);
            }
        }
        if let Some(card) = self.thread_cards.iter_mut().find(|c| c.turn_id == turn_id)
            && !card.change_ids.contains(&change_id)
        {
            card.change_ids.push(change_id);
        }
    }

    /// Looks up the prompt provenance record for a given [`ChangeId`].
    #[must_use]
    pub fn provenance_for(&self, change_id: &ChangeId) -> Option<&ChangeProvenance> {
        self.provenance.iter().find(|p| &p.change_id == change_id)
    }

    /// Forks the thread at `source_turn_id`, preserving all cards up to and including that turn.
    pub fn fork_thread_at(
        &mut self,
        source_turn_id: u64,
        target_worktree_id: Option<String>,
        target_label: impl Into<String>,
    ) -> Option<ThreadForkRecord> {
        if !self
            .thread_cards
            .iter()
            .any(|c| c.turn_id == source_turn_id)
        {
            return None;
        }
        let target_label = target_label.into();
        self.thread_cards.retain(|c| c.turn_id <= source_turn_id);
        let preserved_cards = self.thread_cards.len();
        let fork_id = self.next_fork_id;
        self.next_fork_id = self.next_fork_id.saturating_add(1);
        let turn_id = self.next_turn_id;
        self.next_turn_id = self.next_turn_id.saturating_add(1);
        let title = format!("Fork #{fork_id} from Turn {source_turn_id}");
        let body = format!("Target: {target_label} ({preserved_cards} turn(s) preserved).");
        self.thread_cards.push(ThreadCard {
            turn_id,
            kind: ThreadCardKind::Handoff,
            title,
            body: body.clone(),
            worktree_id: target_worktree_id.clone(),
            change_ids: Vec::new(),
            forked_from_turn: Some(source_turn_id),
        });
        self.selected_turn_id = Some(turn_id);
        self.chat_messages = self
            .thread_cards
            .iter()
            .map(|c| format!("[{:?}] {}", c.kind, c.body))
            .collect();
        let record = ThreadForkRecord {
            fork_id,
            source_turn_id,
            target_worktree_id,
            target_label,
            preserved_cards,
        };
        self.thread_forks.push(record.clone());
        if self.thread_forks.len() > MAX_THREAD_FORKS {
            let excess = self.thread_forks.len() - MAX_THREAD_FORKS;
            self.thread_forks.drain(0..excess);
        }
        Some(record)
    }

    /// Starts a fresh chat transcript and clears composer draft input.
    pub fn new_chat(&mut self) {
        self.chat_messages.clear();
        self.chat_messages
            .push("New conversation started. Use / for commands or @ for context.".to_owned());
        self.thread_cards.clear();
        let _ = self.push_thread_card(
            ThreadCardKind::Handoff,
            "New Conversation",
            "Use / for commands or @ for context.",
            None,
            Vec::new(),
        );
        self.selected_turn_id = None;
        self.chat_composer.input.clear();
        self.chat_composer.attachments.clear();
        self.chat_composer.slash_menu_open = false;
        self.chat_composer.mention_menu_open = false;
    }

    /// Submits the current chat composer buffer, handling Antigravity slash commands.
    /// Returns a compact status message describing the action taken.
    pub fn submit_chat_composer(&mut self) -> String {
        let raw = std::mem::take(&mut self.chat_composer.input);
        let trimmed = raw.trim();
        self.chat_composer.slash_menu_open = false;
        self.chat_composer.mention_menu_open = false;
        if trimmed.is_empty() {
            return "Empty chat input ignored.".to_owned();
        }
        if trimmed == "/plan" || trimmed.starts_with("/plan ") {
            self.chat_composer.active_mode = ChatMode::Plan;
            let rest = trimmed.strip_prefix("/plan").unwrap_or("").trim();
            if !rest.is_empty() {
                self.push_chat(format!("[Plan] {rest}"));
                let _ = self.push_thread_card(
                    ThreadCardKind::Prompt,
                    rest.chars().take(48).collect::<String>(),
                    rest,
                    None,
                    Vec::new(),
                );
            } else {
                self.push_chat("[mode] Switched to Plan mode.");
                let _ = self.push_thread_card(
                    ThreadCardKind::CommandBlock,
                    "Mode: Plan",
                    "Switched to Plan mode.",
                    None,
                    Vec::new(),
                );
            }
            return "Chat mode: Plan.".to_owned();
        }
        if trimmed == "/fast" || trimmed.starts_with("/fast ") {
            self.chat_composer.active_mode = ChatMode::Fast;
            let rest = trimmed.strip_prefix("/fast").unwrap_or("").trim();
            if !rest.is_empty() {
                self.push_chat(format!("[Fast] {rest}"));
                let _ = self.push_thread_card(
                    ThreadCardKind::Prompt,
                    rest.chars().take(48).collect::<String>(),
                    rest,
                    None,
                    Vec::new(),
                );
            } else {
                self.push_chat("[mode] Switched to Fast mode.");
                let _ = self.push_thread_card(
                    ThreadCardKind::CommandBlock,
                    "Mode: Fast",
                    "Switched to Fast mode.",
                    None,
                    Vec::new(),
                );
            }
            return "Chat mode: Fast.".to_owned();
        }
        if trimmed == "/agent" {
            self.chat_composer.active_mode = ChatMode::Agent;
            self.push_chat("[mode] Switched to Agent mode.");
            let _ = self.push_thread_card(
                ThreadCardKind::CommandBlock,
                "Mode: Agent",
                "Switched to Agent mode.",
                None,
                Vec::new(),
            );
            return "Chat mode: Agent.".to_owned();
        }
        if let Some(q) = trimmed.strip_prefix("/btw").map(str::trim) {
            if !q.is_empty() {
                self.push_btw(format!("[btw] {q}"));
            }
            self.btw_drawer_open = true;
            return "Side question added to /btw drawer.".to_owned();
        }
        if trimmed == "/clear" || trimmed == "/new" {
            self.new_chat();
            return "Chat transcript cleared.".to_owned();
        }
        if trimmed == "/compact" {
            let keep = self.chat_messages.len().min(6);
            if self.chat_messages.len() > keep {
                let drop_count = self.chat_messages.len() - keep;
                self.chat_messages.drain(0..drop_count);
            }
            let keep_cards = self.thread_cards.len().min(6);
            if self.thread_cards.len() > keep_cards {
                let drop_count = self.thread_cards.len() - keep_cards;
                self.thread_cards.drain(0..drop_count);
            }
            self.push_chat("[compact] Older transcript entries summarized.");
            let _ = self.push_thread_card(
                ThreadCardKind::Handoff,
                "Context Compacted",
                "Older transcript entries summarized.",
                None,
                Vec::new(),
            );
            return "Chat context compacted.".to_owned();
        }
        if trimmed == "/help" {
            self.push_chat(
                "[help] /plan /fast /agent /btw <q> /ask <q>|<o1>|<o2> /attach <path> /compact /clear /new /schedule /usage /browser",
            );
            let _ = self.push_thread_card(
                ThreadCardKind::CommandBlock,
                "Slash Commands",
                "/plan /fast /agent /btw <q> /ask <q>|<o1>|<o2> /attach <path> /compact /clear /new /schedule /usage /browser",
                None,
                Vec::new(),
            );
            return "Displayed slash command help.".to_owned();
        }
        if let Some(rest) = trimmed.strip_prefix("/attach").map(str::trim) {
            if rest == "clear" {
                self.chat_composer.attachments.clear();
                return "Cleared media attachments.".to_owned();
            }
            if rest.is_empty() {
                return format!(
                    "{} attachment(s) queued.",
                    self.chat_composer.attachments.len()
                );
            }
            return match self.attach_workspace_file(Path::new("."), rest) {
                Ok(att) => format!("Attached {} ({} B).", att.file_name, att.byte_len),
                Err(e) => format!("Attach failed: {e}"),
            };
        }
        if let Some(rest) = trimmed.strip_prefix("/ask ").map(str::trim) {
            let segments: Vec<String> = rest
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if segments.len() >= 3 {
                self.open_question(segments[0].clone(), segments[1..].to_vec(), false);
                return "Opened interactive question card.".to_owned();
            }
            return "Usage: /ask <question> | <option 1> | <option 2>".to_owned();
        }
        for (cmd, label, card_kind) in [
            ("/goal", "Goal Loop", ThreadCardKind::CommandBlock),
            (
                "/grill-me",
                "Requirements Interview",
                ThreadCardKind::Handoff,
            ),
            ("/teamwork", "Parallel Subagents", ThreadCardKind::Handoff),
            ("/boost", "Deep Reasoning", ThreadCardKind::CommandBlock),
            ("/learn", "Learn Draft", ThreadCardKind::ToolCall),
            ("/schedule", "Schedule Task", ThreadCardKind::CommandBlock),
            ("/browser", "Browser Action", ThreadCardKind::CommandBlock),
            ("/usage", "Models & Usage", ThreadCardKind::ToolCall),
            (
                "/plugin",
                "Plugins & Customizations",
                ThreadCardKind::ToolCall,
            ),
            ("/settings", "Settings", ThreadCardKind::CommandBlock),
            ("/agents", "Subagents", ThreadCardKind::Handoff),
            ("/fork", "Session Fork", ThreadCardKind::Handoff),
        ] {
            if trimmed == cmd
                || trimmed
                    .strip_prefix(cmd)
                    .is_some_and(|r| r.starts_with(char::is_whitespace))
            {
                let rest = trimmed.strip_prefix(cmd).unwrap_or("").trim();
                let body = if rest.is_empty() {
                    format!("Dispatched {cmd} workflow.")
                } else {
                    rest.to_owned()
                };
                self.push_chat(format!("[{cmd}] {body}"));
                let _ = self.push_thread_card(card_kind, label, body, None, Vec::new());
                return format!("Workflow {cmd} queued.");
            }
        }
        let mode = self.chat_composer.active_mode;
        self.push_chat(format!("[{mode:?}] {trimmed}"));
        let _ = self.push_thread_card(
            ThreadCardKind::Prompt,
            trimmed.chars().take(48).collect::<String>(),
            trimmed,
            None,
            Vec::new(),
        );
        format!("Submitted {mode:?} prompt.")
    }

    /// Appends a snapshotted `@eN` browser element reference to the chat transcript.
    pub fn add_browser_ref_to_chat(&mut self, index: usize) -> Option<String> {
        let r = self.browser_refs.get(index)?;
        let snippet = format!(
            "[browser {}] {} ({}) on {}",
            r.handle, r.role, r.accessible_name, self.browser_url
        );
        self.push_chat(snippet.clone());
        Some(snippet)
    }

    /// Builds a diagnostic auto-fix prompt and queues it into the chat transcript.
    pub fn queue_diagnostic_autofix(
        &mut self,
        index: usize,
        surrounding_lines: &[&str],
    ) -> Option<DiagnosticAutoFixPlan> {
        let diag = self.diagnostics.get(index)?;
        let plan = build_diagnostic_autofix(diag, surrounding_lines);
        self.chat_composer.input = plan.prompt.clone();
        self.push_chat(format!(
            "[auto-fix] {}:{} {}",
            plan.file_path, plan.line, diag.code
        ));
        Some(plan)
    }

    /// Cycles the permission preset (`Strict -> RequestReview -> ProceedInSandbox -> Auto`).
    pub fn cycle_permission_preset(&mut self) -> PermissionPreset {
        let next = match self.settings_model.preset {
            PermissionPreset::Strict => PermissionPreset::RequestReview,
            PermissionPreset::RequestReview => PermissionPreset::ProceedInSandbox,
            PermissionPreset::ProceedInSandbox => PermissionPreset::Auto,
            PermissionPreset::Auto => PermissionPreset::Strict,
        };
        self.settings_model.preset = next;
        next
    }

    /// Cycles an [`AccessPolicyMode`] (`Deny -> Ask -> Allow -> Deny`).
    pub const fn next_access_mode(mode: AccessPolicyMode) -> AccessPolicyMode {
        match mode {
            AccessPolicyMode::Deny => AccessPolicyMode::Ask,
            AccessPolicyMode::Ask => AccessPolicyMode::Allow,
            AccessPolicyMode::Allow => AccessPolicyMode::Deny,
        }
    }

    /// Opens an inline interactive AskQuestion card.
    pub fn open_question(
        &mut self,
        question: impl Into<String>,
        options: Vec<String>,
        is_multi_select: bool,
    ) {
        if options.is_empty() {
            return;
        }
        self.pending_question = Some(PendingQuestionCard {
            question: question.into(),
            options,
            is_multi_select,
            selected: Vec::new(),
        });
    }

    /// Toggles option `index` inside the active [`PendingQuestionCard`].
    pub fn toggle_question_option(&mut self, index: usize) {
        let Some(ref mut card) = self.pending_question else {
            return;
        };
        if index >= card.options.len() {
            return;
        }
        if card.is_multi_select {
            if let Some(pos) = card.selected.iter().position(|&i| i == index) {
                card.selected.remove(pos);
            } else {
                card.selected.push(index);
                card.selected.sort_unstable();
            }
        } else {
            card.selected = vec![index];
        }
    }

    /// Submits selected option(s), appends the answer to chat, and clears the card.
    pub fn submit_pending_question(&mut self) -> Option<String> {
        let card = self.pending_question.take()?;
        let chosen: Vec<&str> = card
            .selected
            .iter()
            .filter_map(|&idx| card.options.get(idx).map(String::as_str))
            .collect();
        if chosen.is_empty() {
            self.pending_question = Some(card);
            return None;
        }
        let summary = format!("[answer] {} -> {}", card.question, chosen.join(", "));
        self.push_chat(summary.clone());
        Some(summary)
    }

    /// Dismisses the active [`PendingQuestionCard`] without answering.
    pub fn dismiss_pending_question(&mut self) {
        self.pending_question = None;
    }

    /// Cycles the active model identifier in both composer and settings.
    pub fn cycle_model(&mut self) -> String {
        let pos = MODEL_CYCLE
            .iter()
            .position(|&m| m == self.chat_composer.selected_model)
            .unwrap_or(0);
        let next = MODEL_CYCLE[(pos + 1) % MODEL_CYCLE.len()].to_owned();
        self.chat_composer.selected_model = next.clone();
        self.settings_model.active_model = next.clone();
        next
    }

    /// Cycles the thinking effort level (`low -> medium -> high -> xhigh`).
    pub fn cycle_thinking_level(&mut self) -> String {
        let pos = THINKING_CYCLE
            .iter()
            .position(|&t| t == self.chat_composer.thinking_level)
            .unwrap_or(0);
        let next = THINKING_CYCLE[(pos + 1) % THINKING_CYCLE.len()].to_owned();
        self.chat_composer.thinking_level = next.clone();
        self.settings_model.thinking_level = next.clone();
        next
    }

    /// Syncs a persisted [`AntigravitySettingsDto`] from `srxd` into local UI state.
    pub fn apply_settings_dto(&mut self, dto: &AntigravitySettingsDto) {
        self.settings_model.active_model = dto.active_model.clone();
        self.settings_model.thinking_level = dto.thinking_level.clone();
        self.chat_composer.selected_model = dto.active_model.clone();
        self.chat_composer.thinking_level = dto.thinking_level.clone();
        self.settings_model.sandbox_enabled = dto.sandbox_enabled;
        self.settings_model.notifications_enabled = dto.notifications_enabled;
        self.settings_model.keep_awake = dto.keep_awake;
        self.settings_model.preset = match dto.preset.as_str() {
            "strict" => PermissionPreset::Strict,
            "proceed_in_sandbox" => PermissionPreset::ProceedInSandbox,
            "auto" => PermissionPreset::Auto,
            _ => PermissionPreset::RequestReview,
        };
        self.settings_model.non_workspace_file_access = match dto.non_workspace_file_access.as_str()
        {
            "deny" => AccessPolicyMode::Deny,
            "allow" => AccessPolicyMode::Allow,
            _ => AccessPolicyMode::Ask,
        };
        self.settings_model.internet_access = match dto.internet_access.as_str() {
            "deny" => AccessPolicyMode::Deny,
            "allow" => AccessPolicyMode::Allow,
            _ => AccessPolicyMode::Ask,
        };
        self.settings_model.command_allowlist = dto.command_allowlist.clone();
        self.settings_model.command_denylist = dto.command_denylist.clone();
        self.settings_model.browser_allowlist = dto.browser_allowlist.clone();
        self.settings_model.default_thread_provider = dto.default_thread_provider.clone();
        self.settings_model.default_thread_env_mode = dto.default_thread_env_mode.clone();
        self.settings_model.default_prompt_delivery = dto.default_prompt_delivery.clone();
        self.settings_model.auto_checkpoint_per_turn = dto.auto_checkpoint_per_turn;
        self.settings_model.default_pr_base_branch = dto.default_pr_base_branch.clone();
        self.settings_model.control_plane_port = dto.control_plane_port;
        self.settings_model.control_plane_port_offset = dto.control_plane_port_offset;
        self.settings_model.t3_untrusted_hooks_blocked = dto.t3_untrusted_hooks_blocked;
        self.settings_model.require_approval_for_new_devices = dto.require_approval_for_new_devices;
        self.settings_model.show_byo_quota_telemetry = dto.show_byo_quota_telemetry;
    }

    /// Serializes current UI settings into an [`AntigravitySettingsUpdateReq`] for `srxd`.
    #[must_use]
    pub fn to_settings_update_req(&self, workspace_trusted: bool) -> AntigravitySettingsUpdateReq {
        let preset = match self.settings_model.preset {
            PermissionPreset::Strict => "strict",
            PermissionPreset::RequestReview => "request_review",
            PermissionPreset::ProceedInSandbox => "proceed_in_sandbox",
            PermissionPreset::Auto => "auto",
        };
        let access_str = |m: AccessPolicyMode| match m {
            AccessPolicyMode::Deny => "deny",
            AccessPolicyMode::Ask => "ask",
            AccessPolicyMode::Allow => "allow",
        };
        AntigravitySettingsUpdateReq {
            active_model: Some(self.settings_model.active_model.clone()),
            thinking_level: Some(self.settings_model.thinking_level.clone()),
            preset: Some(preset.to_owned()),
            sandbox_enabled: Some(self.settings_model.sandbox_enabled),
            non_workspace_file_access: Some(
                access_str(self.settings_model.non_workspace_file_access).to_owned(),
            ),
            internet_access: Some(access_str(self.settings_model.internet_access).to_owned()),
            notifications_enabled: Some(self.settings_model.notifications_enabled),
            keep_awake: Some(self.settings_model.keep_awake),
            command_allowlist: Some(self.settings_model.command_allowlist.clone()),
            command_denylist: Some(self.settings_model.command_denylist.clone()),
            browser_allowlist: Some(self.settings_model.browser_allowlist.clone()),
            default_thread_provider: Some(self.settings_model.default_thread_provider.clone()),
            default_thread_env_mode: Some(self.settings_model.default_thread_env_mode.clone()),
            default_prompt_delivery: Some(self.settings_model.default_prompt_delivery.clone()),
            auto_checkpoint_per_turn: Some(self.settings_model.auto_checkpoint_per_turn),
            default_pr_base_branch: Some(self.settings_model.default_pr_base_branch.clone()),
            control_plane_port: Some(self.settings_model.control_plane_port),
            control_plane_port_offset: Some(self.settings_model.control_plane_port_offset),
            t3_untrusted_hooks_blocked: Some(self.settings_model.t3_untrusted_hooks_blocked),
            require_approval_for_new_devices: Some(
                self.settings_model.require_approval_for_new_devices,
            ),
            show_byo_quota_telemetry: Some(self.settings_model.show_byo_quota_telemetry),
            project_scoped: self.settings_project_scoped,
            trusted_workspace: workspace_trusted,
            ..AntigravitySettingsUpdateReq::default()
        }
    }

    /// Attaches a workspace-confined file, rejecting `..`, absolute paths, symlinks, and > 10 MiB.
    pub fn attach_workspace_file(
        &mut self,
        workspace_root: &Path,
        rel_path: &str,
    ) -> Result<MediaAttachment, String> {
        let clean = rel_path.trim();
        if clean.is_empty()
            || clean.len() > 256
            || clean
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err("Attachment path must be 1..=256 printable bytes.".to_owned());
        }
        let rel = Path::new(clean);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err("Attachment path must stay inside the workspace.".to_owned());
        }
        let confined = srx_sys::ConfinedDir::open(workspace_root)
            .map_err(|e| format!("Workspace root not accessible: {e}"))?;
        let bytes = srx_sys::OsFs::read_capped_under(
            &srx_sys::NativeFs,
            &confined,
            clean,
            MAX_ATTACHMENT_BYTES.saturating_add(1),
        )
        .map_err(|e| format!("Attachment read blocked: {e}"))?;
        if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
            return Err(format!("Attachment exceeds {MAX_ATTACHMENT_BYTES} bytes."));
        }
        let digest = sha256_hex_lower(&bytes);
        let mime_type = match rel.extension().and_then(|s| s.to_str()).unwrap_or("") {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "svg" => "image/svg+xml",
            "md" => "text/markdown",
            "rs" | "txt" | "toml" | "yaml" | "yml" | "json" => "text/plain",
            _ => "application/octet-stream",
        }
        .to_owned();
        let file_name = rel
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_owned();
        let att = MediaAttachment {
            file_name,
            mime_type,
            byte_len: bytes.len() as u64,
            blake3_hex: digest,
        };
        if !self
            .chat_composer
            .attachments
            .iter()
            .any(|a| a.blake3_hex == att.blake3_hex && a.file_name == att.file_name)
        {
            if self.chat_composer.attachments.len() >= MAX_CHAT_ATTACHMENTS {
                return Err(format!(
                    "Cannot queue more than {MAX_CHAT_ATTACHMENTS} attachments."
                ));
            }
            self.chat_composer.attachments.push(att.clone());
        }
        Ok(att)
    }

    /// Computes live `/` slash and 5-category `@` mention completions for the chat composer.
    pub fn chat_typeahead(&self, workspace_files: &[String]) -> Vec<String> {
        const SLASH: &[&str] = &[
            "/plan",
            "/fast",
            "/agent",
            "/btw",
            "/goal",
            "/compact",
            "/grill-me",
            "/teamwork",
            "/boost",
            "/browser",
            "/learn",
            "/settings",
            "/agents",
            "/attach",
            "/ask",
            "/schedule",
            "/fork",
            "/usage",
            "/plugin",
            "/clear",
            "/new",
            "/help",
        ];
        let input = &self.chat_composer.input;
        if input.starts_with('/') && !input.contains(' ') {
            let needle = input.to_ascii_lowercase();
            return SLASH
                .iter()
                .filter(|cmd| cmd.starts_with(&needle))
                .take(8)
                .map(|cmd| (*cmd).to_owned())
                .collect();
        }
        if let Some(at_pos) = input.rfind('@')
            && !input[at_pos..].contains(' ')
        {
            let raw_q = input[at_pos + 1..].to_ascii_lowercase();
            let mut out = Vec::new();
            let push_capped = |dst: &mut Vec<String>, val: String| {
                if dst.len() < 12 && !dst.contains(&val) {
                    dst.push(val);
                }
            };
            if let Some(q) = raw_q.strip_prefix("conv:") {
                for t in &self.threads {
                    if q.is_empty() || t.title.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@conv:{}", t.title));
                    }
                }
                for f in &self.thread_forks {
                    let fid = format!("fork-{}", f.fork_id);
                    if q.is_empty() || fid.contains(q) {
                        push_capped(&mut out, format!("@conv:{fid}"));
                    }
                }
                return out;
            }
            if let Some(q) = raw_q.strip_prefix("term:") {
                for sa in &self.subagents {
                    if q.is_empty() || sa.conversation_id.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@term:{}", sa.conversation_id));
                    }
                }
                return out;
            }
            if let Some(q) = raw_q.strip_prefix("rule:") {
                for entry in self
                    .customizations
                    .rules
                    .iter()
                    .chain(self.customizations.skills.iter())
                    .chain(self.customizations.hooks.iter())
                {
                    if q.is_empty() || entry.name.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@rule:{}", entry.name));
                    }
                }
                return out;
            }
            if let Some(q) = raw_q.strip_prefix("mcp:") {
                for srv in &self.customizations.mcp_servers {
                    if q.is_empty() || srv.name.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@mcp:{}", srv.name));
                    }
                }
                return out;
            }
            for f in workspace_files {
                if raw_q.is_empty() || f.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@{f}"));
                }
            }
            for t in &self.threads {
                if raw_q.is_empty() || t.title.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@conv:{}", t.title));
                }
            }
            for r in &self.customizations.rules {
                if raw_q.is_empty() || r.name.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@rule:{}", r.name));
                }
            }
            for m in &self.customizations.mcp_servers {
                if raw_q.is_empty() || m.name.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@mcp:{}", m.name));
                }
            }
            return out;
        }
        Vec::new()
    }

    /// Applies the top live `/` or `@` typeahead candidate into `chat_composer.input`.
    pub fn apply_chat_typeahead_top(&mut self, workspace_files: &[String]) -> bool {
        let candidates = self.chat_typeahead(workspace_files);
        let Some(top) = candidates.into_iter().next() else {
            return false;
        };
        if top.starts_with('/') {
            self.chat_composer.input = format!("{top} ");
            return true;
        }
        if let Some(at_pos) = self.chat_composer.input.rfind('@') {
            let prefix = &self.chat_composer.input[..at_pos];
            self.chat_composer.input = format!("{prefix}{top} ");
            return true;
        }
        false
    }

    /// Parses `self.schedule_cron` into `(cron_expr, one_shot_delay_secs)` for `ScheduleCreateReq`.
    pub fn parse_schedule_expr(&self) -> (Option<String>, Option<u64>) {
        let trimmed = self.schedule_cron.trim();
        if let Some(raw_secs) = trimmed.strip_prefix("@once:")
            && let Ok(secs) = raw_secs.parse::<u64>()
            && secs > 0
        {
            return (None, Some(secs));
        }
        (Some(trimmed.to_owned()), None)
    }
}

#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
mod gpui_views {
    use super::short_session_id_prefix;
    use crate::daemon::{DesktopLiveAction, DesktopLiveResult};
    use crate::gpui_app::{DesktopTab, InputTarget, SharbhDesktopView, rgba8_to_gpui};
    use gpui::{Context, FontWeight, IntoElement, SharedString, div, prelude::*, px};
    use srx_editor::InlineCommandStatus;
    use srx_kit::{AuxPaneTab, SettingsSection};

    impl SharbhDesktopView {
        pub(crate) fn render_chat_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let dm = self.effective_density_metrics();
            let composer_active = self.active_input == InputTarget::ChatComposer;
            let show_starters = self.turn_zero_starter_chips_visible() && !self.shell.is_kiosk_tv();
            let mut list = div()
                .flex()
                .flex_col()
                .gap(px((dm.item_gap_px / 2).max(2) as f32))
                .flex_1();
            for msg in self.ag.chat_messages.iter().rev().take(24).rev() {
                list = list.child(
                    div()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(msg.clone()),
                );
            }
            let mode_label = format!("Mode: {:?}", self.ag.chat_composer.active_mode);
            let header = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child("ADE Chat Canvas (/ commands, @ mentions, /btw drawer)"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("btn-chat-mode")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_selection))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let next = this.ag.cycle_chat_mode();
                                    this.status_message = format!("Chat mode: {next:?}.");
                                    cx.notify();
                                }))
                                .child(mode_label),
                        )
                        .child(
                            div()
                                .id("btn-chat-new")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ag.new_chat();
                                    this.status_message = "New chat started.".to_owned();
                                    cx.notify();
                                }))
                                .child("New Chat"),
                        )
                        .child(
                            div()
                                .id("btn-chat-fork")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.fork_active_session(false);
                                    cx.notify();
                                }))
                                .child("Fork"),
                        )
                        .child(
                            div()
                                .id("btn-chat-btw")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(if self.ag.btw_drawer_open {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                }))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ag.btw_drawer_open = !this.ag.btw_drawer_open;
                                    cx.notify();
                                }))
                                .child(format!("/btw ({})", self.ag.btw_drawer.len())),
                        )
                        .child(
                            div()
                                .id("btn-chat-model")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let m = this.ag.cycle_model();
                                    this.status_message = format!("Model: {m}.");
                                    cx.notify();
                                }))
                                .child(self.ag.chat_composer.selected_model.clone()),
                        )
                        .child(
                            div()
                                .id("btn-chat-thinking")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let t = this.ag.cycle_thinking_level();
                                    this.status_message = format!("Thinking: {t}.");
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{} | Att: {}",
                                    self.ag.chat_composer.thinking_level,
                                    self.ag.chat_composer.attachments.len()
                                )),
                        ),
                );

            let mut chip_row = div().flex().flex_row().flex_wrap().gap_1();
            for chip in [
                "/plan ",
                "/fast ",
                "/btw ",
                "/compact",
                "/clear",
                "@AGENTS.md ",
            ] {
                let text = chip.to_owned();
                chip_row = chip_row.child(
                    div()
                        .id(SharedString::from(format!("chat-chip-{}", chip.trim())))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ag.chat_composer.input.push_str(&text);
                            let _ = this.focus_input(InputTarget::ChatComposer);
                            cx.notify();
                        }))
                        .child(chip.trim().to_owned()),
                );
            }

            let mut col = div()
                .flex()
                .flex_col()
                .gap(px(dm.item_gap_px as f32))
                .flex_1()
                .child(header)
                .child(list);

            if show_starters {
                let mut starter_row = div()
                    .id("chat-starter-chips")
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_center()
                    .gap(px(dm.item_gap_px as f32));
                for (id, label, action) in [
                    ("starter-chip-files", "Browse Files", "files"),
                    ("starter-chip-terminal", "Open Terminal", "terminal"),
                    ("starter-chip-diff", "Review Diff", "diff"),
                    ("starter-chip-ide", "Switch to IDE", "ide"),
                ] {
                    starter_row = starter_row.child(
                        div()
                            .id(id)
                            .px(px(dm.row_px as f32))
                            .py(px(dm.row_py as f32))
                            .rounded_md()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.run_starter_chip_action(action);
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                col = col.child(starter_row);
            }

            if let Some(ref draft) = self.ag.pending_learn {
                let d_kind = draft.kind.clone();
                let d_slug = draft.slug.clone();
                let d_md = draft.markdown.clone();
                let d_sha = draft.content_sha256_hex.clone();
                let short_sha = &d_sha[..d_sha.floor_char_boundary(12)];
                col = col.child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(format!(
                                    "/learn draft: {} (sha256={}..., redactions={})",
                                    draft.target_rel_path, short_sha, draft.redaction_count
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id("btn-learn-approve")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.status_pass))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            match this.shell.dispatch_live_action(
                                                DesktopLiveAction::LearnApply(
                                                    srx_proto::LearnApplyReq {
                                                        kind: d_kind.clone(),
                                                        slug: d_slug.clone(),
                                                        markdown: d_md.clone(),
                                                        confirmed_sha256_hex: d_sha.clone(),
                                                    },
                                                ),
                                            ) {
                                                Ok(DesktopLiveResult::LearnApplied(r)) => {
                                                    this.ag.pending_learn = None;
                                                    this.ag.push_chat(format!(
                                                        "[learn] saved {} ({} B)",
                                                        r.target_rel_path, r.bytes_written
                                                    ));
                                                    this.status_message = format!(
                                                        "Saved /learn artifact {}",
                                                        r.target_rel_path
                                                    );
                                                }
                                                Ok(_) => {}
                                                Err(e) => {
                                                    this.status_message =
                                                        format!("/learn apply failed: {e}");
                                                }
                                            }
                                            cx.notify();
                                        }))
                                        .child("Approve & Save"),
                                )
                                .child(
                                    div()
                                        .id("btn-learn-dismiss")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.ag.pending_learn = None;
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        ),
                );
            }

            if !self.ag.chat_composer.attachments.is_empty() {
                let mut att_row = div().flex().flex_row().flex_wrap().gap_1();
                for att in &self.ag.chat_composer.attachments {
                    att_row = att_row.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                            .child(format!("{} ({} B)", att.file_name, att.byte_len)),
                    );
                }
                att_row = att_row.child(
                    div()
                        .id("btn-att-clear")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.chat_composer.attachments.clear();
                            this.status_message = "Cleared attachments.".to_owned();
                            cx.notify();
                        }))
                        .child("Clear Att"),
                );
                col = col.child(att_row);
            }

            if let Some(ref qcard) = self.ag.pending_question {
                let mut opt_row = div().flex().flex_row().flex_wrap().gap_1();
                for (idx, opt) in qcard.options.iter().enumerate() {
                    let is_sel = qcard.selected.contains(&idx);
                    opt_row = opt_row.child(
                        div()
                            .id(SharedString::from(format!("btn-ask-opt-{idx}")))
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(if is_sel {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .border_1()
                            .border_color(rgba8_to_gpui(if is_sel {
                                chrome.accent_primary
                            } else {
                                chrome.border_subtle
                            }))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ag.toggle_question_option(idx);
                                cx.notify();
                            }))
                            .child(opt.clone()),
                    );
                }
                col = col.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .child(format!("Question: {}", qcard.question)),
                        )
                        .child(opt_row)
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id("btn-ask-submit")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.status_pass))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(msg) = this.ag.submit_pending_question() {
                                                this.status_message = msg;
                                            }
                                            cx.notify();
                                        }))
                                        .child("Submit Answer"),
                                )
                                .child(
                                    div()
                                        .id("btn-ask-dismiss")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.ag.dismiss_pending_question();
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        ),
                );
            }

            if self.ag.btw_drawer_open {
                let mut btw_list = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.accent_primary))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .child("/btw Read-Only Side Drawer (isolated from main transcript)"),
                    );
                if self.ag.btw_drawer.is_empty() {
                    btw_list = btw_list.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child("Use `/btw <question>` to ask a side question."),
                    );
                } else {
                    for line in self.ag.btw_drawer.iter().rev().take(8).rev() {
                        btw_list = btw_list.child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(line.clone()),
                        );
                    }
                }
                col = col.child(btw_list);
            }

            let ws_files: Vec<String> = self
                .workspace
                .files
                .iter()
                .take(128)
                .map(|f| f.rel_path.clone())
                .collect();
            let typeahead = self.ag.chat_typeahead(&ws_files);
            if !typeahead.is_empty() {
                let mut ta_row = div().flex().flex_row().flex_wrap().gap_1();
                for cand in typeahead {
                    let chosen = cand.clone();
                    ta_row = ta_row.child(
                        div()
                            .id(SharedString::from(format!("chat-ta-{cand}")))
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_selection))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if chosen.starts_with('/') {
                                    this.ag.chat_composer.input = format!("{chosen} ");
                                } else if let Some(at_pos) = this.ag.chat_composer.input.rfind('@')
                                {
                                    let prefix = this.ag.chat_composer.input[..at_pos].to_owned();
                                    this.ag.chat_composer.input = format!("{prefix}{chosen} ");
                                }
                                let _ = this.focus_input(InputTarget::ChatComposer);
                                cx.notify();
                            }))
                            .child(cand),
                    );
                }
                col = col.child(ta_row);
            }

            let composer_row = div()
                .flex()
                .flex_row()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .id("input-chat-composer")
                        .flex_1()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8_to_gpui(if composer_active {
                            chrome.accent_primary
                        } else {
                            chrome.border_subtle
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if self.ag.chat_composer.input.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(InputTarget::ChatComposer);
                            cx.notify();
                        }))
                        .child(if self.ag.chat_composer.input.is_empty() {
                            "Click to type prompt, /slash command, or @mention...".to_owned()
                        } else if composer_active {
                            format!("{}|", self.ag.chat_composer.input)
                        } else {
                            self.ag.chat_composer.input.clone()
                        }),
                )
                .child(
                    div()
                        .id("btn-chat-send")
                        .px_3()
                        .py_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_chat_composer_live();
                            cx.notify();
                        }))
                        .child("Send"),
                );

            col.child(chip_row).child(composer_row).child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("btn-oc-delivery")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_selection))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc.delivery_mode = match this.oc.delivery_mode {
                                            srx_proto::InboxDeliveryMode::Steer => {
                                                srx_proto::InboxDeliveryMode::Queue
                                            }
                                            srx_proto::InboxDeliveryMode::Queue => {
                                                srx_proto::InboxDeliveryMode::Steer
                                            }
                                        };
                                        this.status_message =
                                            format!("Delivery mode: {:?}.", this.oc.delivery_mode);
                                        cx.notify();
                                    }))
                                    .child(format!("Delivery: {:?}", self.oc.delivery_mode)),
                            )
                            .child(
                                div()
                                    .id("btn-oc-agent-mode")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_cycle_agent_mode();
                                        cx.notify();
                                    }))
                                    .child(format!("Agent: {}", self.oc.agent_mode)),
                            )
                            .child(
                                div()
                                    .id("btn-oc-effort")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc.settings.reasoning_effort =
                                            this.oc.settings.reasoning_effort.cycle();
                                        cx.notify();
                                    }))
                                    .child(format!(
                                        "Effort: {}",
                                        self.oc.settings.reasoning_effort.label()
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-oc-thinking")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc.show_thinking = !this.oc.show_thinking;
                                        cx.notify();
                                    }))
                                    .child(format!("Thinking: {}", self.oc.show_thinking)),
                            )
                            .child(
                                div()
                                    .id("btn-oc-new-session")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_create_session();
                                        cx.notify();
                                    }))
                                    .child("New OC"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-compact")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_compact();
                                        cx.notify();
                                    }))
                                    .child("Compact"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-revert-stage")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let phase = if this.oc.revert_staged {
                                            srx_proto::RevertPhaseDto::Clear
                                        } else {
                                            srx_proto::RevertPhaseDto::Stage
                                        };
                                        this.oc_revert(phase);
                                        cx.notify();
                                    }))
                                    .child(if self.oc.revert_staged {
                                        "Clear Revert"
                                    } else {
                                        "Stage Revert"
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-oc-revert-commit")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_revert(srx_proto::RevertPhaseDto::Commit);
                                        cx.notify();
                                    }))
                                    .child("Commit"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-revert-undo")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_revert(srx_proto::RevertPhaseDto::Undo);
                                        cx.notify();
                                    }))
                                    .child("Undo"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-revert-redo")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_revert(srx_proto::RevertPhaseDto::Redo);
                                        cx.notify();
                                    }))
                                    .child("Redo"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-ask-btw")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_send_prompt(
                                            "Summarize current context.".to_owned(),
                                            true,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Ask /btw"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-interrupt")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.status_warn))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_interrupt();
                                        cx.notify();
                                    }))
                                    .child("Interrupt"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-export")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_export_session();
                                        cx.notify();
                                    }))
                                    .child("Export"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-move")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_move_session("repo-alt".to_owned());
                                        cx.notify();
                                    }))
                                    .child("Move"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-fork")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_fork_session();
                                        cx.notify();
                                    }))
                                    .child("Fork"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-archive")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.status_fail))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_archive_session();
                                        cx.notify();
                                    }))
                                    .child("Archive"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-voice-check")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_voice_check("status check".to_owned());
                                        cx.notify();
                                    }))
                                    .child("Voice Check"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-add-note")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_add_diff_comment(
                                            "src/lib.rs".to_owned(),
                                            "Verify boundary check.".to_owned(),
                                        );
                                        cx.notify();
                                    }))
                                    .child("Add Note"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-pair-qr")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc_create_pair_qr();
                                        cx.notify();
                                    }))
                                    .child("Pair QR"),
                            )
                            .child(
                                div()
                                    .id("btn-oc-next-tip")
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.oc.next_dx_tip();
                                        cx.notify();
                                    }))
                                    .child("Next Tip"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .child(format!(
                                        "Pins: {} | Queued: {} | Sessions: {}",
                                        self.oc.pinned_ids.len(),
                                        self.oc.inbox.iter().filter(|i| !i.consumed).count(),
                                        self.oc.filtered_sessions().len()
                                    )),
                            ),
                    )
                    .when(!self.oc.pinned_ids.is_empty(), |el| {
                        let mut pin_row =
                            div().flex().flex_row().flex_wrap().items_center().gap_1();
                        for pin_id in self.oc.pinned_ids.iter().take(6) {
                            let up_id = pin_id.clone();
                            let down_id = pin_id.clone();
                            let unpin_id = pin_id.clone();
                            pin_row = pin_row.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(pin_id.clone())
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("pin-up-{pin_id}")))
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc.move_pin_up(&up_id);
                                                this.oc_sync_pins_replace();
                                                cx.notify();
                                            }))
                                            .child("^"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("pin-dn-{pin_id}")))
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc.move_pin_down(&down_id);
                                                this.oc_sync_pins_replace();
                                                cx.notify();
                                            }))
                                            .child("v"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("pin-rm-{pin_id}")))
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.status_warn))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc.toggle_pin_local(&unpin_id);
                                                this.oc_sync_pins_replace();
                                                cx.notify();
                                            }))
                                            .child("x"),
                                    ),
                            );
                        }
                        el.child(pin_row)
                    })
                    .child({
                        let sess_search_active = self.active_input == InputTarget::OcSessionSearch;
                        let tl_find_active = self.active_input == InputTarget::OcTimelineFind;
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("input-oc-session-search")
                                    .flex_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(if sess_search_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.border_subtle
                                    }))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(
                                        if self.oc.session_query.is_empty() {
                                            chrome.fg_muted
                                        } else {
                                            chrome.fg_primary
                                        },
                                    ))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.focus_input(InputTarget::OcSessionSearch);
                                        cx.notify();
                                    }))
                                    .child(if self.oc.session_query.is_empty() {
                                        if sess_search_active {
                                            "Search Sessions: |".to_owned()
                                        } else {
                                            "Search Sessions...".to_owned()
                                        }
                                    } else if sess_search_active {
                                        format!("{}|", self.oc.session_query)
                                    } else {
                                        self.oc.session_query.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .id("input-oc-timeline-find")
                                    .flex_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(if tl_find_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.border_subtle
                                    }))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(
                                        if self.oc.timeline_find.is_empty() {
                                            chrome.fg_muted
                                        } else {
                                            chrome.fg_primary
                                        },
                                    ))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.focus_input(InputTarget::OcTimelineFind);
                                        cx.notify();
                                    }))
                                    .child(if self.oc.timeline_find.is_empty() {
                                        if tl_find_active {
                                            "Find in Timeline: |".to_owned()
                                        } else {
                                            "Find in Timeline...".to_owned()
                                        }
                                    } else if tl_find_active {
                                        format!("{}|", self.oc.timeline_find)
                                    } else {
                                        self.oc.timeline_find.clone()
                                    }),
                            )
                    })
                    .when(!self.oc.sessions.is_empty(), |el| {
                        let mut sess_row =
                            div().flex().flex_row().flex_wrap().items_center().gap_1();
                        for s in self.oc.filtered_sessions().into_iter().take(6) {
                            let sid_sel = s.session_id.clone();
                            let sid_pin = s.session_id.clone();
                            let is_active =
                                self.oc.active_session_id.as_deref() == Some(s.session_id.as_str());
                            let is_pinned = self.oc.pinned_ids.contains(&s.session_id);
                            let short_id = short_session_id_prefix(&s.session_id);
                            sess_row = sess_row.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(if is_active {
                                        chrome.bg_selection
                                    } else {
                                        chrome.bg_elevated
                                    }))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("oc-sel-{short_id}")))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_select_session(sid_sel.clone());
                                                cx.notify();
                                            }))
                                            .child({
                                                let parent_suffix = s
                                                    .parent_session_id
                                                    .as_deref()
                                                    .filter(|p| !p.is_empty())
                                                    .map(|p| {
                                                        format!(
                                                            " <- {}",
                                                            &p[..p.floor_char_boundary(8)]
                                                        )
                                                    })
                                                    .unwrap_or_default();
                                                format!(
                                                    "{short_id} ({}{parent_suffix})",
                                                    s.agent_mode
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("oc-pin-{short_id}")))
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc.toggle_pin_local(&sid_pin);
                                                this.oc_sync_pins_replace();
                                                cx.notify();
                                            }))
                                            .child(if is_pinned { "*" } else { "+" }),
                                    ),
                            );
                        }
                        el.child(sess_row)
                    })
                    .when(!self.oc.nodes.is_empty(), |el| {
                        let mut node_list = div().flex().flex_col().gap_1();
                        for node in self.oc.filtered_nodes().into_iter().rev().take(6).rev() {
                            if node.role == "reasoning" && !self.oc.show_thinking {
                                continue;
                            }
                            let taint_tag = if node.tainted { " [tainted]" } else { "" };
                            let node_color = if node.tainted {
                                chrome.status_warn
                            } else {
                                chrome.fg_secondary
                            };
                            node_list = node_list.child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(node_color))
                                    .child(format!("[{}{taint_tag}] {}", node.role, node.content)),
                            );
                        }
                        el.child(node_list)
                    })
                    .when(self.oc.inbox.iter().any(|i| !i.consumed), |el| {
                        let mut inbox_list = div().flex().flex_col().gap_1();
                        for item in self.oc.inbox.iter().filter(|i| !i.consumed).take(6) {
                            let iid = item.inbox_id;
                            let btn_id = SharedString::from(format!("oc-cancel-inbox-{iid}"));
                            inbox_list = inbox_list.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "Pending #{} [{}] {}",
                                        item.inbox_id, item.mode, item.payload_json
                                    ))
                                    .child(
                                        div()
                                            .id(btn_id)
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.status_warn))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_cancel_inbox(iid);
                                                cx.notify();
                                            }))
                                            .child("Cancel"),
                                    ),
                            );
                        }
                        el.child(inbox_list)
                    })
                    .when(!self.oc.diff_comments.is_empty(), |el| {
                        let mut dc_list = div().flex().flex_col().gap_1();
                        for c in self.oc.diff_comments.iter().take(4) {
                            let resolved = self.oc.resolved_comment_ids.contains(&c.annotation_id);
                            let cid = c.annotation_id.clone();
                            let btn_id = SharedString::from(format!("oc-resolve-comment-{cid}"));
                            dc_list = dc_list.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(if resolved {
                                                chrome.status_pass
                                            } else {
                                                chrome.fg_secondary
                                            }))
                                            .child(format!(
                                                "{}:{}-{} [{}] {}{}",
                                                c.file_path,
                                                c.line_start,
                                                c.line_end,
                                                c.author,
                                                c.body,
                                                if resolved { " [resolved]" } else { "" }
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id(btn_id)
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_toggle_resolve_comment(cid.clone());
                                                cx.notify();
                                            }))
                                            .child(if resolved { "Reopen" } else { "Resolve" }),
                                    ),
                            );
                        }
                        el.child(dc_list)
                    })
                    .when(!self.oc.machines.is_empty(), |el| {
                        let mut m_row = div().flex().flex_row().flex_wrap().items_center().gap_1();
                        for m in self.oc.machines.iter().take(4) {
                            let lbl = m.label.clone();
                            let tr = m.transport.clone();
                            let host = m.host.clone();
                            let btn_id = SharedString::from(format!("oc-rm-machine-{lbl}"));
                            m_row = m_row.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!("{} ({})", m.label, m.transport))
                                    .child(
                                        div()
                                            .id(btn_id)
                                            .cursor_pointer()
                                            .text_color(rgba8_to_gpui(chrome.status_fail))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_remove_machine(
                                                    lbl.clone(),
                                                    tr.clone(),
                                                    host.clone(),
                                                );
                                                cx.notify();
                                            }))
                                            .child("Remove"),
                                    ),
                            );
                        }
                        el.child(m_row)
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(self.oc.current_dx_tip()),
                    ),
            )
        }

        pub(crate) fn render_schedules_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let prompt_active = self.active_input == InputTarget::SchedulePrompt;
            let mut list = div().flex().flex_col().gap_1();
            if self.ag.schedules.is_empty() {
                list = list.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No scheduled tasks. Enter a prompt above and click Create."),
                );
            } else {
                for s in &self.ag.schedules {
                    let id_toggle = s.automation_id.clone();
                    let next_enabled = !s.enabled;
                    let id_run = s.automation_id.clone();
                    let id_del = s.automation_id.clone();
                    list = list.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "{} | enabled={} | {} | {}",
                                        s.automation_id, s.enabled, s.cron_expr, s.prompt_text
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "sched-toggle-{}",
                                                s.automation_id
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_selection))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.shell.dispatch_live_action(
                                                    DesktopLiveAction::ScheduleToggle(
                                                        srx_proto::ScheduleToggleReq {
                                                            automation_id: id_toggle.clone(),
                                                            enabled: next_enabled,
                                                        },
                                                    ),
                                                );
                                                match res {
                                                    Ok(_) => this.refresh_schedules(),
                                                    Err(e) => {
                                                        this.status_message =
                                                            format!("Toggle failed: {e}")
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(if s.enabled { "Pause" } else { "Enable" }),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "sched-run-{}",
                                                s.automation_id
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.shell.dispatch_live_action(
                                                    DesktopLiveAction::ScheduleRunNow(
                                                        srx_proto::ScheduleIdReq {
                                                            automation_id: id_run.clone(),
                                                        },
                                                    ),
                                                );
                                                match res {
                                                    Ok(_) => {
                                                        this.status_message =
                                                            format!("Ran schedule {id_run}.");
                                                        this.refresh_schedules();
                                                    }
                                                    Err(e) => {
                                                        this.status_message =
                                                            format!("Run failed: {e}")
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child("Run Now"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "sched-del-{}",
                                                s.automation_id
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.status_fail))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.shell.dispatch_live_action(
                                                    DesktopLiveAction::ScheduleDelete(
                                                        srx_proto::ScheduleIdReq {
                                                            automation_id: id_del.clone(),
                                                        },
                                                    ),
                                                );
                                                match res {
                                                    Ok(_) => this.refresh_schedules(),
                                                    Err(e) => {
                                                        this.status_message =
                                                            format!("Delete failed: {e}")
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child("Delete"),
                                    ),
                            ),
                    );
                }
            }
            let cron_active = self.active_input == InputTarget::ScheduleCron;
            let mut cadence_row = div().flex().flex_row().gap_1().items_center();
            for preset in ["*/15 * * * *", "0 * * * *", "@once:60"] {
                let p_val = preset.to_owned();
                cadence_row = cadence_row.child(
                    div()
                        .id(SharedString::from(format!("sched-preset-{preset}")))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(if self.ag.schedule_cron == preset {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ag.schedule_cron = p_val.clone();
                            cx.notify();
                        }))
                        .child(preset),
                );
            }
            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .child("Scheduled Tasks (Cron & One-Shot Timers)"),
                        )
                        .child(
                            div()
                                .id("btn-sched-refresh")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.refresh_schedules();
                                    cx.notify();
                                }))
                                .child("Refresh"),
                        ),
                )
                .child(cadence_row)
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .id("input-sched-cron")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8_to_gpui(if cron_active {
                                    chrome.accent_primary
                                } else {
                                    chrome.border_subtle
                                }))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::ScheduleCron);
                                    cx.notify();
                                }))
                                .child(if cron_active {
                                    format!("{}|", self.ag.schedule_cron)
                                } else {
                                    self.ag.schedule_cron.clone()
                                }),
                        )
                        .child(
                            div()
                                .id("input-sched-prompt")
                                .flex_1()
                                .p_2()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8_to_gpui(if prompt_active {
                                    chrome.accent_primary
                                } else {
                                    chrome.border_subtle
                                }))
                                .text_xs()
                                .text_color(rgba8_to_gpui(if self.ag.schedule_prompt.is_empty() {
                                    chrome.fg_muted
                                } else {
                                    chrome.fg_primary
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::SchedulePrompt);
                                    cx.notify();
                                }))
                                .child(if self.ag.schedule_prompt.is_empty() {
                                    "Click to enter schedule prompt...".to_owned()
                                } else if prompt_active {
                                    format!("{}|", self.ag.schedule_prompt)
                                } else {
                                    self.ag.schedule_prompt.clone()
                                }),
                        )
                        .child(
                            div()
                                .id("btn-sched-create")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.create_schedule_from_input();
                                    cx.notify();
                                }))
                                .child("Create"),
                        ),
                )
                .child(list)
        }

        pub(crate) fn render_plugins_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let c = &self.ag.customizations;
            let mut list = div().flex().flex_col().gap_1();
            if self.ag.plugins_marketplace_view {
                let mkt = &self.shell.subsystems().marketplace;
                let active_tap = mkt.active_tap().to_owned();
                let visible_rows = mkt.visible_rows();
                let mut tap_row = div().flex().flex_row().flex_wrap().gap_1();
                for (label, tap_opt, elem_id) in [
                    ("Sharbh (hub)", None, "tab-market-tap-hub"),
                    ("Shulni", Some("shulni"), "tab-market-tap-shulni"),
                    ("Prangri", Some("prangri"), "tab-market-tap-prangri"),
                ] {
                    let tap_key = tap_opt.unwrap_or(srx_proto::HUB_DEFAULT_TAP_ID);
                    let active = active_tap == tap_key;
                    let next_tap = tap_opt.map(str::to_owned);
                    tap_row = tap_row.child(
                        div()
                            .id(elem_id)
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .text_xs()
                            .bg(rgba8_to_gpui(if active {
                                chrome.accent_primary
                            } else {
                                chrome.bg_elevated
                            }))
                            .text_color(rgba8_to_gpui(if active {
                                chrome.bg_canvas
                            } else {
                                chrome.fg_muted
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let _ = this.shell.dispatch_subsystem_action(
                                    crate::subsystems::SubsystemAction::MarketplaceSelectTap {
                                        tap: next_tap.clone(),
                                    },
                                );
                                this.refresh_marketplace();
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                list = list.child(tap_row).child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(format!(
                            "Tap [{active_tap}] · {} rows · snapshot v{} · rev {}",
                            visible_rows.len(),
                            mkt.snapshot_version,
                            mkt.revocation_epoch
                        )),
                );
                if visible_rows.is_empty() {
                    let empty_msg = if active_tap == srx_proto::HUB_DEFAULT_TAP_ID {
                        "No verified Hub listings cached. Click Refresh or run srx hub sync."
                            .to_owned()
                    } else {
                        format!(
                            "No verified {active_tap} listings cached. Click Refresh or run srx hub sync --brand {active_tap}."
                        )
                    };
                    list = list.child(
                        div()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(empty_msg),
                    );
                } else {
                    for row in visible_rows.into_iter().take(12) {
                        let badge =
                            format!("{} · {} · {}", row.trust_tier, row.status, row.license_spdx);
                        let mut card = div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                                            .child(format!("{} v{}", row.id, row.version)),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgba8_to_gpui(
                                                if row.trust_tier == "blocked" {
                                                    chrome.status_fail
                                                } else if row.status == "yanked" {
                                                    chrome.status_warn
                                                } else {
                                                    chrome.status_pass
                                                },
                                            ))
                                            .child(badge),
                                    ),
                            );
                        if !row.summary.is_empty() {
                            card = card.child(
                                div()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .child(row.summary.clone()),
                            );
                        }
                        card = card.child(match row.install_command.as_deref() {
                            Some(cmd) => div()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .child(cmd.to_owned()),
                            None => div()
                                .text_color(rgba8_to_gpui(chrome.status_fail))
                                .child("Install blocked by policy".to_owned()),
                        });
                        list = list.child(card);
                    }
                }
            } else {
                for (group, items) in [
                    ("Rules", &c.rules),
                    ("Skills", &c.skills),
                    ("Plugins", &c.plugins),
                    ("Hooks", &c.hooks),
                    ("MCP Servers", &c.mcp_servers),
                    ("Sidecars", &c.sidecars),
                ] {
                    let detail = if items.is_empty() {
                        "none".to_owned()
                    } else {
                        items
                            .iter()
                            .take(6)
                            .map(|i| match &i.trigger {
                                Some(t) => format!("{} [{t}]", i.name),
                                None => i.name.clone(),
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    list = list.child(
                        div()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("{group}: {} installed ({detail})", items.len())),
                    );
                }
            }
            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .child("Plugins, Marketplace & Customizations (.agents/)"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id("btn-plugins-mode")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_selection))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.ag.plugins_marketplace_view =
                                                !this.ag.plugins_marketplace_view;
                                            if this.ag.plugins_marketplace_view
                                                && this
                                                    .shell
                                                    .subsystems()
                                                    .marketplace
                                                    .rows()
                                                    .is_empty()
                                                && this.shell.daemon_state_dir().is_some()
                                            {
                                                this.refresh_marketplace();
                                            }
                                            cx.notify();
                                        }))
                                        .child(if self.ag.plugins_marketplace_view {
                                            "Show Installed"
                                        } else {
                                            "Marketplace"
                                        }),
                                )
                                .child(
                                    div()
                                        .id("btn-plugins-refresh")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if this.ag.plugins_marketplace_view {
                                                this.refresh_marketplace();
                                            } else {
                                                this.refresh_customizations();
                                            }
                                            cx.notify();
                                        }))
                                        .child("Refresh"),
                                ),
                        ),
                )
                .child(list)
        }

        pub(crate) fn render_browser_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let url_active = self.active_input == InputTarget::BrowserUrl;
            let mut refs = div().flex().flex_col().gap_1();
            if self.ag.browser_refs.is_empty() {
                refs = refs.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No @eN refs snapshotted yet. Click Snapshot @eN."),
                );
            } else {
                for (idx, r) in self.ag.browser_refs.iter().enumerate() {
                    let target_click = r.clone();
                    let target_add = r.clone();
                    refs = refs.child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .items_center()
                            .gap_2()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "{} [{}] {} (epoch {})",
                                        r.handle, r.role, r.accessible_name, r.frame_epoch
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("browser-click-{idx}")))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                match this.shell.dispatch_live_action(
                                                    DesktopLiveAction::BrowserAct(
                                                        srx_proto::BrowserActReq {
                                                            profile: "default".to_owned(),
                                                            target: target_click.clone(),
                                                            action_json: r#"{"kind":"Click"}"#
                                                                .to_owned(),
                                                        },
                                                    ),
                                                ) {
                                                    Ok(_) => {
                                                        this.status_message = format!(
                                                            "Clicked {}.",
                                                            target_click.handle
                                                        );
                                                    }
                                                    Err(e) => {
                                                        this.status_message =
                                                            format!("Browser click failed: {e}");
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child("Click"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "browser-add-chat-{idx}"
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_selection))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                match this.shell.dispatch_live_action(
                                                    DesktopLiveAction::BrowserAddToChat(
                                                        srx_proto::BrowserAddToChatReq {
                                                            profile: "default".to_owned(),
                                                            handle: target_add.handle.clone(),
                                                            frame_epoch: target_add.frame_epoch,
                                                        },
                                                    ),
                                                ) {
                                                    Ok(DesktopLiveResult::BrowserSelection(
                                                        sel,
                                                    )) => {
                                                        let snippet = format!(
                                                            "[browser {}] {} ({}) on {}",
                                                            sel.element_handle,
                                                            sel.role,
                                                            sel.text_snippet,
                                                            sel.origin
                                                        );
                                                        this.ag.push_chat(snippet);
                                                        this.status_message = format!(
                                                            "Added {} to Chat.",
                                                            sel.element_handle
                                                        );
                                                    }
                                                    _ => {
                                                        if this
                                                            .ag
                                                            .add_browser_ref_to_chat(idx)
                                                            .is_some()
                                                        {
                                                            this.status_message =
                                                                "Added browser element to Chat."
                                                                    .to_owned();
                                                        }
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child("Add to Chat"),
                                    ),
                            ),
                    );
                }
            }
            let mut logs = div().flex().flex_col().gap_1();
            for line in self.ag.browser_logs.iter().rev().take(8).rev() {
                logs = logs.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(line.clone()),
                );
            }
            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .debug_selector(|| "browser-qa-tab".to_owned())
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child("Out-of-Process Browser (srx-webview IPC | Vault Auto-Block)"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .id("input-browser-url")
                                .debug_selector(|| "input-browser-url".to_owned())
                                .flex_1()
                                .p_2()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8_to_gpui(if url_active {
                                    chrome.accent_primary
                                } else {
                                    chrome.border_subtle
                                }))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::BrowserUrl);
                                    cx.notify();
                                }))
                                .child(if url_active {
                                    format!("{}|", self.ag.browser_url)
                                } else {
                                    self.ag.browser_url.clone()
                                }),
                        )
                        .child(
                            div()
                                .id("btn-browser-open")
                                .debug_selector(|| "btn-browser-open".to_owned())
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.browser_open_active();
                                    cx.notify();
                                }))
                                .child("Open Profile"),
                        )
                        .child(
                            div()
                                .id("btn-browser-nav")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.browser_navigate_active();
                                    cx.notify();
                                }))
                                .child("Navigate"),
                        )
                        .child(
                            div()
                                .id("btn-browser-snap")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.browser_snapshot_active();
                                    cx.notify();
                                }))
                                .child("Snapshot @eN"),
                        )
                        .child(
                            div()
                                .id("btn-browser-logs")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.browser_fetch_logs();
                                    cx.notify();
                                }))
                                .child("Logs"),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .child(self.ag.browser_status.clone()),
                )
                .child(refs)
                .child(logs)
        }

        pub(crate) fn render_settings_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let search_active = self.active_input == InputTarget::SettingsSearch;
            let mut section_row = div().flex().flex_row().gap_2();
            for sec in [
                SettingsSection::Preferences,
                SettingsSection::Agent,
                SettingsSection::System,
            ] {
                let active = self.ag.settings_section == sec;
                let label = format!("{sec:?}");
                section_row = section_row.child(
                    div()
                        .id(SharedString::from(format!("settings-sec-{label}")))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(if active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ag.settings_section = sec;
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            let controls = div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(
                    div()
                        .id("btn-set-preset")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let next = this.ag.cycle_permission_preset();
                            this.status_message = format!("Preset: {next:?}.");
                            cx.notify();
                        }))
                        .child(format!("Preset: {:?}", self.ag.settings_model.preset)),
                )
                .child(
                    div()
                        .id("btn-set-sandbox")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.sandbox_enabled =
                                !this.ag.settings_model.sandbox_enabled;
                            cx.notify();
                        }))
                        .child(format!(
                            "Sandbox: {}",
                            self.ag.settings_model.sandbox_enabled
                        )),
                )
                .child(
                    div()
                        .id("btn-set-file")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.non_workspace_file_access =
                                crate::antigravity::AntigravityDeskState::next_access_mode(
                                    this.ag.settings_model.non_workspace_file_access,
                                );
                            cx.notify();
                        }))
                        .child(format!(
                            "Files: {:?}",
                            self.ag.settings_model.non_workspace_file_access
                        )),
                )
                .child(
                    div()
                        .id("btn-set-net")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.internet_access =
                                crate::antigravity::AntigravityDeskState::next_access_mode(
                                    this.ag.settings_model.internet_access,
                                );
                            cx.notify();
                        }))
                        .child(format!(
                            "Internet: {:?}",
                            self.ag.settings_model.internet_access
                        )),
                )
                .child(
                    div()
                        .id("btn-set-notif")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.notifications_enabled =
                                !this.ag.settings_model.notifications_enabled;
                            cx.notify();
                        }))
                        .child(format!(
                            "Notify: {}",
                            self.ag.settings_model.notifications_enabled
                        )),
                )
                .child(
                    div()
                        .id("btn-set-awake")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.keep_awake = !this.ag.settings_model.keep_awake;
                            cx.notify();
                        }))
                        .child(format!("Keep Awake: {}", self.ag.settings_model.keep_awake)),
                )
                .child(
                    div()
                        .id("btn-set-scope")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(if self.ag.settings_project_scoped {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_project_scoped = !this.ag.settings_project_scoped;
                            cx.notify();
                        }))
                        .child(if self.ag.settings_project_scoped {
                            if self.shell.workspace_trusted() {
                                "Scope: Project"
                            } else {
                                "Scope: Project (tighten-only)"
                            }
                        } else {
                            "Scope: Global"
                        }),
                )
                .child(
                    div()
                        .id("btn-set-width")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_compact_width = !this.ag.settings_compact_width;
                            cx.notify();
                        }))
                        .child(if self.ag.settings_compact_width {
                            "Content Width: Narrow"
                        } else {
                            "Content Width: Wide"
                        }),
                )
                .child(
                    div()
                        .id("btn-set-bg")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_run_in_background =
                                !this.ag.settings_run_in_background;
                            cx.notify();
                        }))
                        .child(format!(
                            "Background: {}",
                            self.ag.settings_run_in_background
                        )),
                )
                .child(
                    div()
                        .id("btn-set-updates")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_auto_check_updates =
                                !this.ag.settings_auto_check_updates;
                            cx.notify();
                        }))
                        .child(format!(
                            "Auto-Check Updates: {}",
                            self.ag.settings_auto_check_updates
                        )),
                )
                .child(
                    div()
                        .id("btn-set-clear-allow")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ag.settings_model.command_allowlist.clear();
                            this.ag.settings_model.browser_allowlist.clear();
                            this.status_message =
                                "Cleared command and browser allowlists.".to_owned();
                            cx.notify();
                        }))
                        .child(format!(
                            "Allowlists (cmd:{} deny:{} web:{}) [Clear]",
                            self.ag.settings_model.command_allowlist.len(),
                            self.ag.settings_model.command_denylist.len(),
                            self.ag.settings_model.browser_allowlist.len()
                        )),
                )
                .child(
                    div()
                        .id("btn-set-usage")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_usage_summary();
                            cx.notify();
                        }))
                        .child("Refresh Usage"),
                )
                .child(
                    div()
                        .id("btn-set-save")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.status_pass))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_inverse))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let req = this
                                .ag
                                .to_settings_update_req(this.shell.workspace_trusted());
                            match this
                                .shell
                                .dispatch_live_action(DesktopLiveAction::SettingsUpdate(req))
                            {
                                Ok(DesktopLiveResult::Settings(dto)) => {
                                    this.ag.apply_settings_dto(&dto);
                                    this.status_message =
                                        format!("Saved settings (preset={}).", dto.preset);
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    this.status_message = format!("Settings save failed: {e}");
                                }
                            }
                            cx.notify();
                        }))
                        .child("Save Settings"),
                )
                .child(
                    div()
                        .id("btn-set-reload")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            match this
                                .shell
                                .dispatch_live_action(DesktopLiveAction::SettingsGet)
                            {
                                Ok(DesktopLiveResult::Settings(dto)) => {
                                    this.ag.apply_settings_dto(&dto);
                                    this.status_message =
                                        format!("Loaded settings (preset={}).", dto.preset);
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    this.status_message = format!("Settings reload failed: {e}");
                                }
                            }
                            cx.notify();
                        }))
                        .child("Reload Settings"),
                );

            let usage_line = match &self.ag.usage {
                Some(u) => format!(
                    "Usage: model={} | tokens={}/{} | sessions={} | schedules={} | breaker={}",
                    u.active_model,
                    u.prompt_tokens,
                    u.completion_tokens,
                    u.active_sessions,
                    u.active_schedules,
                    u.circuit_breaker_state
                ),
                None => "Usage: offline (click Refresh Usage when srxd is connected).".to_owned(),
            };

            let mut rows = div().flex().flex_col().gap_1();
            for (sec, key, val) in self.ag.filtered_settings() {
                if !self.ag.settings_search.is_empty() || sec == self.ag.settings_section {
                    rows = rows.child(
                        div()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("{key}: {val}")),
                    );
                }
            }
            let mut oc_sidebar = div().flex().flex_col().gap_1().w(px(164.0));
            for page in crate::opencode_desk::OpenCodeSettingsPage::ALL {
                let active = self.oc.settings.active_page == page;
                oc_sidebar = oc_sidebar.child(
                    div()
                        .id(SharedString::from(format!("oc-set-{}", page.label())))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(if active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .border_1()
                        .border_color(rgba8_to_gpui(if active {
                            chrome.accent_primary
                        } else {
                            chrome.border_subtle
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.oc.settings.active_page = page;
                            cx.notify();
                        }))
                        .child(page.label()),
                );
            }
            let active_page = self.oc.settings.active_page;
            let oc_actions = div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_1()
                .child(
                    div()
                        .id("oc-btn-effort")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.settings.reasoning_effort =
                                this.oc.settings.reasoning_effort.cycle();
                            cx.notify();
                        }))
                        .child(format!(
                            "Effort: {}",
                            self.oc.settings.reasoning_effort.label()
                        )),
                )
                .child(
                    div()
                        .id("oc-btn-buffer")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.cycle_compaction_buffer();
                            cx.notify();
                        }))
                        .child(format!(
                            "Compaction: {}%",
                            self.oc.settings.compaction_buffer_pct
                        )),
                )
                .child(
                    div()
                        .id("oc-btn-send-key")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.toggle_send_shortcut();
                            cx.notify();
                        }))
                        .child(format!("Send: {}", self.oc.settings.send_shortcut)),
                )
                .child(
                    div()
                        .id("oc-btn-diff-style")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.settings.diff_mode = this.oc.settings.diff_mode.toggle();
                            cx.notify();
                        }))
                        .child(format!("Diff: {}", self.oc.settings.diff_mode.label())),
                )
                .child(
                    div()
                        .id("oc-btn-revert-toggle")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.settings.two_phase_revert = !this.oc.settings.two_phase_revert;
                            cx.notify();
                        }))
                        .child(format!(
                            "2-Phase Revert: {}",
                            self.oc.settings.two_phase_revert
                        )),
                )
                .child(
                    div()
                        .id("oc-btn-voice-gate")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc.settings.voice_safety_gate =
                                !this.oc.settings.voice_safety_gate;
                            cx.notify();
                        }))
                        .child(format!(
                            "Voice Gate: {}",
                            self.oc.settings.voice_safety_gate
                        )),
                )
                .child(
                    div()
                        .id("oc-btn-sync-srxd")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc_refresh_all();
                            cx.notify();
                        }))
                        .child("Sync srxd"),
                )
                .child(
                    div()
                        .id("oc-btn-add-machine")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc_add_machine(
                                "devbox".to_owned(),
                                "ssh".to_owned(),
                                "devbox.local".to_owned(),
                            );
                            cx.notify();
                        }))
                        .child("+ SSH Host"),
                )
                .child(
                    div()
                        .id("oc-btn-add-auth")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc_register_keychain_ref(
                                "openai".to_owned(),
                                "default".to_owned(),
                                "keychain://openai/default".to_owned(),
                            );
                            cx.notify();
                        }))
                        .child("+ Keychain Ref"),
                );

            let mut oc_detail = div()
                .flex()
                .flex_col()
                .flex_1()
                .gap_1()
                .p_2()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!(
                            "OpenCode Settings · {} — {}",
                            active_page.label(),
                            active_page.description()
                        )),
                )
                .child(oc_actions)
                .when(!self.oc.auth_accounts.is_empty(), |el| {
                    let mut auth_row = div().flex().flex_row().flex_wrap().items_center().gap_1();
                    for acct in self.oc.auth_accounts.iter().take(8) {
                        let sw_prov = acct.provider.clone();
                        let sw_lbl = acct.handle_label.clone();
                        let lo_prov = acct.provider.clone();
                        let lo_lbl = acct.handle_label.clone();
                        let sw_id = SharedString::from(format!("oc-auth-sw-{sw_prov}-{sw_lbl}"));
                        let lo_id = SharedString::from(format!("oc-auth-lo-{lo_prov}-{lo_lbl}"));
                        auth_row = auth_row.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_pass))
                                .child(format!(
                                    "keychain: {}/{} ({} · {})",
                                    acct.provider, acct.handle_label, acct.auth_kind, acct.status
                                ))
                                .child(
                                    div()
                                        .id(sw_id)
                                        .cursor_pointer()
                                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.oc_switch_auth(sw_prov.clone(), sw_lbl.clone());
                                            cx.notify();
                                        }))
                                        .child("Switch"),
                                )
                                .child(
                                    div()
                                        .id(lo_id)
                                        .cursor_pointer()
                                        .text_color(rgba8_to_gpui(chrome.status_warn))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.oc_logout_auth(lo_prov.clone(), lo_lbl.clone());
                                            cx.notify();
                                        }))
                                        .child("Logout"),
                                ),
                        );
                    }
                    el.child(auth_row)
                });
            for line in self.oc.settings_detail_rows(active_page) {
                oc_detail = oc_detail.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(line),
                );
            }
            let oc_settings_panel = div()
                .flex()
                .flex_row()
                .gap_2()
                .child(oc_sidebar)
                .child(oc_detail);

            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child("Settings (14 OpenCode Categories + Preferences / Agent / System)"),
                )
                .child(
                    div()
                        .id("input-settings-search")
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8_to_gpui(if search_active {
                            chrome.accent_primary
                        } else {
                            chrome.border_subtle
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if self.ag.settings_search.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(InputTarget::SettingsSearch);
                            cx.notify();
                        }))
                        .child(if self.ag.settings_search.is_empty() {
                            "Click to search settings...".to_owned()
                        } else if search_active {
                            format!("{}|", self.ag.settings_search)
                        } else {
                            self.ag.settings_search.clone()
                        }),
                )
                .child(section_row)
                .child(controls)
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .child(usage_line),
                )
                .child(oc_settings_panel)
                .child(rows)
        }

        pub(crate) fn render_aux_pane(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let mut tabs = div().flex().flex_row().flex_wrap().gap_1();
            for tab in AuxPaneTab::ALL {
                let active = self.ag.aux_tab == tab;
                tabs = tabs.child(
                    div()
                        .id(SharedString::from(format!("aux-{}", tab.label())))
                        .px_1()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(if active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ag.aux_tab = tab;
                            cx.notify();
                        }))
                        .child(tab.label()),
                );
            }
            let (content, detail_rows): (String, Vec<String>) = match self.ag.aux_tab {
                AuxPaneTab::Subagents => (
                    format!("Subagents active: {}/16", self.ag.subagents.len()),
                    self.ag
                        .subagents
                        .iter()
                        .take(6)
                        .map(|s| format!("{} [{}] {}", s.conversation_id, s.type_name, s.role))
                        .collect(),
                ),
                AuxPaneTab::BackgroundTasks => (
                    format!("Schedules: {}", self.ag.schedules.len()),
                    self.ag
                        .schedules
                        .iter()
                        .take(6)
                        .map(|s| format!("{} [{}]", s.cron_expr, s.prompt_text))
                        .collect(),
                ),
                AuxPaneTab::Artifacts => (
                    format!("Active tab: {}", self.active_tab.label()),
                    Vec::new(),
                ),
                AuxPaneTab::FilesChanged => (
                    format!(
                        "Inline diff hunks: {}",
                        self.ag.inline_diff.as_ref().map_or(0, |d| d.hunks.len())
                    ),
                    self.ag
                        .inline_diff
                        .as_ref()
                        .map(|d| {
                            d.hunks
                                .iter()
                                .take(6)
                                .enumerate()
                                .map(|(i, h)| format!("H{i}: {:?}", h.state))
                                .collect()
                        })
                        .unwrap_or_default(),
                ),
                AuxPaneTab::Terminals => (
                    format!("PTY sessions: {}", self.shell.live_state().sessions.len()),
                    self.shell
                        .live_state()
                        .sessions
                        .iter()
                        .take(6)
                        .map(|s| format!("{} ({})", s.session_id, s.program))
                        .collect(),
                ),
                AuxPaneTab::McpApps => (
                    format!("MCP servers: {}", self.ag.customizations.mcp_servers.len()),
                    self.ag
                        .customizations
                        .mcp_servers
                        .iter()
                        .take(6)
                        .map(|m| format!("{} ({})", m.name, m.scope))
                        .collect(),
                ),
                AuxPaneTab::Browser => (
                    format!(
                        "{} ({} refs)",
                        self.ag.browser_url,
                        self.ag.browser_refs.len()
                    ),
                    self.ag
                        .browser_refs
                        .iter()
                        .take(6)
                        .map(|r| format!("{} [{}] {}", r.handle, r.role, r.accessible_name))
                        .collect(),
                ),
            };
            let mut body_box = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_primary))
                .child(content);
            for line in detail_rows {
                body_box = body_box.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .child(line),
                );
            }
            if self.ag.aux_tab == AuxPaneTab::Subagents {
                let mut sa_controls = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_1()
                    .child(
                        div()
                            .id("btn-sa-refresh")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_selection))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Ok(DesktopLiveResult::Subagents(rows)) = this
                                    .shell
                                    .dispatch_live_action(DesktopLiveAction::SubagentList)
                                {
                                    this.ag.subagents = rows;
                                    this.status_message = "Subagents refreshed.".to_owned();
                                }
                                cx.notify();
                            }))
                            .child("Refresh"),
                    )
                    .child(
                        div()
                            .id("btn-sa-spawn")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                match this.shell.dispatch_live_action(
                                    DesktopLiveAction::SubagentSpawn(srx_proto::SubagentSpawnReq {
                                        type_name: "research".to_owned(),
                                        role: "Codebase Researcher".to_owned(),
                                        prompt: "Inspect workspace context.".to_owned(),
                                        workspace_mode: Some("inherit".to_owned()),
                                    }),
                                ) {
                                    Ok(DesktopLiveResult::Subagent(sa)) => {
                                        this.status_message =
                                            format!("Spawned {}.", sa.conversation_id);
                                        this.ag.subagents.push(sa);
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        this.status_message = format!("Spawn failed: {e}");
                                    }
                                }
                                cx.notify();
                            }))
                            .child("+ Research"),
                    );
                for sa in self.ag.subagents.iter().take(4) {
                    let cid = sa.conversation_id.clone();
                    let cid_msg = cid.clone();
                    let cid_msg_label = cid_msg[..cid_msg.floor_char_boundary(6)].to_owned();
                    sa_controls = sa_controls
                        .child(
                            div()
                                .id(SharedString::from(format!("btn-sa-msg-{cid_msg}")))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match this.shell.dispatch_live_action(
                                        DesktopLiveAction::SubagentMessage(
                                            srx_proto::SubagentMessageReq {
                                                conversation_id: cid_msg.clone(),
                                                message: "Report status.".to_owned(),
                                            },
                                        ),
                                    ) {
                                        Ok(DesktopLiveResult::SubagentMessaged(r)) => {
                                            this.status_message = format!(
                                                "Messaged {} (inbox={}).",
                                                r.conversation_id, r.inbox_len
                                            );
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            this.status_message = format!("Message failed: {e}");
                                        }
                                    }
                                    cx.notify();
                                }))
                                .child(format!("Msg {cid_msg_label}")),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("btn-sa-kill-{cid}")))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this
                                        .shell
                                        .dispatch_live_action(DesktopLiveAction::SubagentKill(
                                            srx_proto::SubagentKillReq {
                                                conversation_id: Some(cid.clone()),
                                                kill_all: false,
                                            },
                                        ))
                                        .is_ok()
                                    {
                                        this.ag.subagents.retain(|s| s.conversation_id != cid);
                                    }
                                    cx.notify();
                                }))
                                .child(format!(
                                    "Kill {}",
                                    &sa.conversation_id
                                        [..sa.conversation_id.floor_char_boundary(6)]
                                )),
                        );
                }
                body_box = body_box.child(sa_controls);
            } else if self.ag.aux_tab == AuxPaneTab::BackgroundTasks {
                let mut sc_controls = div().flex().flex_row().flex_wrap().gap_1().child(
                    div()
                        .id("btn-sc-refresh")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Ok(DesktopLiveResult::Schedules(rows)) = this
                                .shell
                                .dispatch_live_action(DesktopLiveAction::ScheduleList)
                            {
                                this.ag.schedules = rows;
                                this.status_message = "Schedules refreshed.".to_owned();
                            }
                            cx.notify();
                        }))
                        .child("Refresh"),
                );
                for sc in self.ag.schedules.iter().take(4) {
                    let aid = sc.automation_id.clone();
                    let aid_toggle = aid.clone();
                    let aid_del = aid.clone();
                    let next_enabled = !sc.enabled;
                    sc_controls = sc_controls
                        .child(
                            div()
                                .id(SharedString::from(format!("btn-sc-run-{aid}")))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this
                                        .shell
                                        .dispatch_live_action(DesktopLiveAction::ScheduleRunNow(
                                            srx_proto::ScheduleIdReq {
                                                automation_id: aid.clone(),
                                            },
                                        ))
                                        .is_ok()
                                    {
                                        this.status_message = format!("Triggered {aid}.");
                                    }
                                    cx.notify();
                                }))
                                .child("Run Now"),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("btn-sc-tog-{aid_toggle}")))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Ok(DesktopLiveResult::Schedule(updated)) = this
                                        .shell
                                        .dispatch_live_action(DesktopLiveAction::ScheduleToggle(
                                            srx_proto::ScheduleToggleReq {
                                                automation_id: aid_toggle.clone(),
                                                enabled: next_enabled,
                                            },
                                        ))
                                        && let Some(slot) = this
                                            .ag
                                            .schedules
                                            .iter_mut()
                                            .find(|s| s.automation_id == aid_toggle)
                                    {
                                        *slot = updated;
                                    }
                                    cx.notify();
                                }))
                                .child(if sc.enabled { "Pause" } else { "Resume" }),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("btn-sc-del-{aid_del}")))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this
                                        .shell
                                        .dispatch_live_action(DesktopLiveAction::ScheduleDelete(
                                            srx_proto::ScheduleIdReq {
                                                automation_id: aid_del.clone(),
                                            },
                                        ))
                                        .is_ok()
                                    {
                                        this.ag.schedules.retain(|s| s.automation_id != aid_del);
                                    }
                                    cx.notify();
                                }))
                                .child("Delete"),
                        );
                }
                body_box = body_box.child(sc_controls);
            } else if self.ag.aux_tab == AuxPaneTab::Artifacts {
                let mut art = div().flex().flex_col().gap_1();
                for card in self.ag.thread_cards.iter().rev().take(4) {
                    art = art.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                            .child(format!("[{:?}] {}", card.kind, card.title)),
                    );
                }
                if let Some(ref draft) = self.ag.pending_learn {
                    art = art.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .child(format!("/learn draft: {}", draft.target_rel_path)),
                    );
                }
                art = art.child(
                    div()
                        .id("btn-art-chat")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_tab(DesktopTab::Chat);
                            cx.notify();
                        }))
                        .child("Inspect in Chat"),
                );
                body_box = body_box.child(art);
            } else if self.ag.aux_tab == AuxPaneTab::FilesChanged {
                body_box = body_box.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_1()
                        .child(
                            div()
                                .id("btn-fc-accept")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ide_apply_inline_diff();
                                    cx.notify();
                                }))
                                .child("Accept Diff"),
                        )
                        .child(
                            div()
                                .id("btn-fc-undo")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ide_undo_inline_command();
                                    cx.notify();
                                }))
                                .child("Undo Checkpoint"),
                        )
                        .child(
                            div()
                                .id("btn-fc-diff")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_selection))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.select_tab(DesktopTab::Diff);
                                    cx.notify();
                                }))
                                .child("Open Diff Tab"),
                        ),
                );
            } else if self.ag.aux_tab == AuxPaneTab::Terminals {
                body_box = body_box.child(
                    div()
                        .id("btn-term-sessions")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_tab(DesktopTab::Sessions);
                            cx.notify();
                        }))
                        .child("Open Sessions"),
                );
            }
            div()
                .flex()
                .flex_col()
                .gap_2()
                .w(px(260.0))
                .p_2()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_l_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(tabs)
                .child(body_box)
                .child(
                    div()
                        .id("aux-open-chat")
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_tab(DesktopTab::Chat);
                            cx.notify();
                        }))
                        .child("Open Chat Canvas"),
                )
        }

        pub(crate) fn render_ide_overlay_bar(
            &self,
            cx: &mut Context<'_, Self>,
        ) -> impl IntoElement {
            let chrome = self.shell.active_palette();
            let chrome = chrome.chrome();
            let mut row = div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle));

            if self.ag.ide_completion.is_active() {
                let kind_label = format!("Tab: {:?}", self.ag.ide_completion.kind);
                row = row
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .child(kind_label),
                    )
                    .child(
                        div()
                            .id("btn-ide-tab-accept")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ide_accept_tab_full();
                                cx.notify();
                            }))
                            .child("Accept"),
                    )
                    .child(
                        div()
                            .id("btn-ide-tab-word")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ide_accept_tab_word();
                                cx.notify();
                            }))
                            .child("Word"),
                    )
                    .child(
                        div()
                            .id("btn-ide-tab-dismiss")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ag.ide_completion.dismiss();
                                cx.notify();
                            }))
                            .child("Dismiss"),
                    );
            } else {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("Tab: idle"),
                );
            }

            if let Some(ref ic) = self.ag.inline_command {
                let status = ic.status;
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!("Cmd+I: {status:?}")),
                );
                if self.active_input == InputTarget::InlineCommand {
                    row = row.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("{}|", self.ag.inline_cmd_prompt)),
                    );
                }
                if status == InlineCommandStatus::Previewing {
                    row = row
                        .child(
                            div()
                                .id("btn-ide-cmd-accept")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_pass))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ide_accept_inline_command();
                                    cx.notify();
                                }))
                                .child("Accept"),
                        )
                        .child(
                            div()
                                .id("btn-ide-cmd-reject")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_fail))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ide_reject_inline_command();
                                    cx.notify();
                                }))
                                .child("Reject"),
                        );
                }
            } else {
                row = row.child(
                    div()
                        .id("btn-ide-cmd-open")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_inline_command_prompt();
                            cx.notify();
                        }))
                        .child("Cmd+I"),
                );
            }

            if self.ag.last_inline_checkpoint.is_some() {
                row = row.child(
                    div()
                        .id("btn-ide-cmd-undo")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ide_undo_inline_command();
                            cx.notify();
                        }))
                        .child("Undo Cmd+I"),
                );
            }

            for (idx, lens) in self.ag.code_lenses.iter().take(4).enumerate() {
                let prompt = format!(
                    "{} `{}` at line {}",
                    lens.label,
                    lens.symbol_name,
                    lens.line + 1
                );
                row = row.child(
                    div()
                        .id(SharedString::from(format!("lens-{idx}")))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ag.chat_composer.input = prompt.clone();
                            this.select_tab(DesktopTab::Chat);
                            let _ = this.focus_input(InputTarget::ChatComposer);
                            cx.notify();
                        }))
                        .child(format!("{}: {}", lens.symbol_name, lens.label)),
                );
            }

            if let Some(ref ov) = self.ag.inline_diff {
                for (hidx, entry) in ov.hunks.iter().take(3).enumerate() {
                    row = row
                        .child(
                            div()
                                .id(SharedString::from(format!("ov-acc-{hidx}")))
                                .px_1()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_pass))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut d) = this.ag.inline_diff {
                                        let _ = d.accept_hunk(hidx);
                                    }
                                    cx.notify();
                                }))
                                .child(format!("H{hidx}+ ({:?})", entry.state)),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("ov-rej-{hidx}")))
                                .px_1()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut d) = this.ag.inline_diff {
                                        let _ = d.reject_hunk(hidx);
                                    }
                                    cx.notify();
                                }))
                                .child(format!("H{hidx}-")),
                        );
                }
                row = row.child(
                    div()
                        .id("btn-ide-diff-apply")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ide_apply_inline_diff();
                            cx.notify();
                        }))
                        .child("Apply Hunks"),
                );
            }

            if !self.ag.diagnostics.is_empty() {
                row = row.child(
                    div()
                        .id("btn-ide-diag-fix")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.status_warn))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_inverse))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.ag.queue_diagnostic_autofix(0, &[]).is_some() {
                                this.select_tab(DesktopTab::Chat);
                                let _ = this.focus_input(InputTarget::ChatComposer);
                            }
                            cx.notify();
                        }))
                        .child(format!("Fix ({})", self.ag.diagnostics.len())),
                );
            }

            row
        }

        fn fork_active_session(&mut self, isolated_worktree: bool) {
            let sid = self
                .selected_session
                .clone()
                .unwrap_or_else(|| "active".to_owned());
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::SessionFork(srx_proto::SessionForkReq {
                    session_id: sid,
                    turn_index: None,
                    isolated_worktree,
                    worktree_slug: None,
                })) {
                Ok(DesktopLiveResult::SessionForked(r)) => {
                    self.ag.push_chat(format!(
                        "[fork] {} -> {} ({})",
                        r.parent_session_id, r.new_session_id, r.workspace_path
                    ));
                    self.status_message = format!("Forked session {}.", r.new_session_id);
                }
                Ok(_) => self.status_message = "Unexpected daemon fork response.".to_owned(),
                Err(e) => self.status_message = format!("Fork failed: {e}"),
            }
        }

        fn refresh_schedules(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::ScheduleList)
            {
                Ok(DesktopLiveResult::Schedules(rows)) => {
                    self.status_message = format!("Loaded {} schedule(s).", rows.len());
                    self.ag.schedules = rows;
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Schedule refresh failed: {e}"),
            }
        }

        pub(crate) fn create_schedule_from_input(&mut self) {
            let prompt = self.ag.schedule_prompt.trim().to_owned();
            if prompt.is_empty() {
                self.status_message = "Enter a schedule prompt first.".to_owned();
                return;
            }
            let repo_root = self
                .workspace
                .root
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (cron_expr, one_shot_delay_secs) = self.ag.parse_schedule_expr();
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::ScheduleCreate(
                    srx_proto::ScheduleCreateReq {
                        repo_root,
                        cron_expr,
                        one_shot_delay_secs,
                        prompt_text: prompt,
                        autonomy_mode: Some(0),
                        egress_tier: Some(0),
                        enabled: true,
                    },
                )) {
                Ok(DesktopLiveResult::Schedule(rec)) => {
                    self.ag.schedule_prompt.clear();
                    self.status_message = format!("Created schedule {}.", rec.automation_id);
                    self.refresh_schedules();
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Create schedule failed: {e}"),
            }
        }

        fn refresh_customizations(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::CustomizationList)
            {
                Ok(DesktopLiveResult::Customizations(c)) => {
                    self.status_message = format!(
                        "Loaded {} skill(s), {} plugin(s).",
                        c.skills.len(),
                        c.plugins.len()
                    );
                    self.ag.customizations = c;
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Customizations failed: {e}"),
            }
        }

        fn refresh_usage_summary(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::UsageSummary)
            {
                Ok(DesktopLiveResult::UsageSummary(u)) => {
                    self.status_message = format!("Usage refreshed ({}).", u.active_model);
                    self.ag.usage = Some(u);
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Usage failed: {e}"),
            }
        }

        pub(crate) fn browser_open_active(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::BrowserOpen(srx_proto::BrowserOpenReq {
                    profile: "default".to_owned(),
                    user_agent_override: None,
                    preview_proxy_only: true,
                    allow_downloads: false,
                })) {
                Ok(_) => {
                    self.ag.browser_status = "Opened isolated profile 'default'.".to_owned();
                    self.status_message = "Browser profile opened.".to_owned();
                }
                Err(e) => {
                    self.ag.browser_status = format!("Open failed or offline: {e}");
                    self.status_message = format!("Browser open failed: {e}");
                }
            }
        }

        pub(crate) fn browser_navigate_active(&mut self) {
            let url = self.ag.browser_url.trim().to_owned();
            if url.is_empty() {
                return;
            }
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::BrowserNavigate(
                    srx_proto::BrowserNavigateReq {
                        profile: "default".to_owned(),
                        url: url.clone(),
                        elements: Vec::new(),
                    },
                )) {
                Ok(_) => {
                    self.ag.browser_status = format!("Loaded {url}");
                    self.status_message = format!("Browser navigated to {url}.");
                }
                Err(e) => {
                    self.ag.browser_status = format!("Blocked or offline: {e}");
                    self.status_message = format!("Browser navigate failed: {e}");
                }
            }
        }

        fn browser_snapshot_active(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::BrowserSnapshot(
                    srx_proto::BrowserSnapshotReq {
                        profile: "default".to_owned(),
                        max_tokens: 800,
                    },
                )) {
                Ok(DesktopLiveResult::BrowserSnapshot(snap)) => {
                    self.ag.browser_status = format!(
                        "Snapshot {} (epoch {}, {} refs)",
                        snap.profile,
                        snap.frame_epoch,
                        snap.elements.len()
                    );
                    self.ag.browser_refs = snap.elements;
                    self.status_message = "Browser snapshot updated.".to_owned();
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Browser snapshot failed: {e}"),
            }
        }

        fn browser_fetch_logs(&mut self) {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::BrowserLogs(srx_proto::BrowserLogsReq {
                    profile: "default".to_owned(),
                })) {
                Ok(DesktopLiveResult::BrowserLogs(payload)) => {
                    for c in payload.console {
                        self.ag
                            .push_browser_log(format!("[{}] {}", c.level, c.message));
                    }
                    for n in payload.network {
                        self.ag.push_browser_log(format!(
                            "[net {}] {} {}",
                            n.status, n.method, n.url_origin
                        ));
                    }
                    self.status_message = "Browser logs updated.".to_owned();
                }
                Ok(_) => {}
                Err(e) => self.status_message = format!("Browser logs failed: {e}"),
            }
        }
    }
}

#[cfg(any(feature = "gpui-native", feature = "gpui-headless", test))]
fn short_session_id_prefix(id: &str) -> &str {
    &id[..id.floor_char_boundary(8)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_editor::{DiagnosticSeverity, RopeBuffer, TextBuffer};
    use srx_proto::{BufferRev, ByteOffset};

    #[test]
    fn antigravity_desk_state_settings_aux_and_code_lenses() {
        let mut state = AntigravityDeskState::default();
        assert!(!state.aux_pane_open);
        assert!(state.browser_url.is_empty());
        assert!(state.toggle_aux_pane());
        assert!(!state.toggle_aux_pane());
        state.settings_search = "sandbox".to_owned();
        assert_eq!(state.filtered_settings().len(), 1);
        state.refresh_code_lenses("pub fn run_task() {}\n", "rs");
        assert!(
            state
                .code_lenses
                .iter()
                .any(|l| l.symbol_name == "run_task")
        );
    }

    #[test]
    fn chat_composer_slash_commands_and_btw_isolation() {
        let mut state = AntigravityDeskState::default();
        state.chat_composer.input = "/plan design auth".to_owned();
        let _ = state.submit_chat_composer();
        assert_eq!(state.chat_composer.active_mode, ChatMode::Plan);

        let before = state.chat_messages.len();
        state.chat_composer.input = "/btw check token ttl".to_owned();
        let _ = state.submit_chat_composer();
        assert_eq!(state.chat_messages.len(), before);
        assert!(state.btw_drawer_open);
        assert_eq!(state.btw_drawer.len(), 1);

        state.chat_composer.input = "/clear".to_owned();
        let _ = state.submit_chat_composer();
        assert_eq!(state.chat_messages.len(), 1);
    }

    #[test]
    fn browser_add_to_chat_settings_toggles_and_ide_lifecycle() {
        let mut state = AntigravityDeskState::default();
        state.browser_refs.push(BrowserElementRefDto {
            handle: "@e1".to_owned(),
            role: "button".to_owned(),
            accessible_name: "Submit".to_owned(),
            frame_epoch: 1,
        });
        assert!(state.add_browser_ref_to_chat(0).is_some());
        assert!(
            state
                .chat_messages
                .last()
                .is_some_and(|m| m.contains("@e1"))
        );

        assert_eq!(
            state.cycle_permission_preset(),
            PermissionPreset::ProceedInSandbox
        );
        assert_eq!(
            AntigravityDeskState::next_access_mode(state.settings_model.non_workspace_file_access),
            AccessPolicyMode::Allow
        );

        let mut buf = RopeBuffer::from_str("fn main() {}\n");
        let rev = buf.rev();
        state
            .ide_completion
            .propose_inline(ByteOffset(10), 0, "/* ok */", rev);
        assert!(state.ide_completion.is_active());
        assert!(state.ide_completion.accept_full(&mut buf).is_ok());
        assert!(!state.ide_completion.is_active());

        let mut ic =
            InlineCommandSession::open_at_cursor(ByteOffset(0), BufferRev(buf.rev().0), "add doc");
        assert!(ic.stage_proposal(&buf, "/// docs\n".to_owned()).is_ok());
        assert!(ic.accept(&mut buf).is_ok());

        state.diagnostics.push(EditorDiagnostic {
            file_path: "src/main.rs".to_owned(),
            line: 1,
            col: 1,
            code: "E0425".to_owned(),
            message: "cannot find value".to_owned(),
            severity: DiagnosticSeverity::Error,
        });
        assert!(
            state
                .queue_diagnostic_autofix(0, &["fn main() {}"])
                .is_some()
        );
        assert!(state.chat_composer.input.contains("E0425"));
    }

    #[test]
    fn chat_typeahead_and_schedule_oneshot_parsing() {
        let mut state = AntigravityDeskState::default();
        let files = vec!["src/main.rs".to_owned(), "src/router.rs".to_owned()];

        state.chat_composer.input = "/pl".to_owned();
        assert_eq!(state.chat_typeahead(&files), vec!["/plan", "/plugin"]);
        assert!(state.apply_chat_typeahead_top(&files));
        assert_eq!(state.chat_composer.input, "/plan ");

        state.chat_composer.input = "inspect @rou".to_owned();
        assert_eq!(state.chat_typeahead(&files), vec!["@src/router.rs"]);
        assert!(state.apply_chat_typeahead_top(&files));
        assert_eq!(state.chat_composer.input, "inspect @src/router.rs ");

        assert_eq!(
            state.parse_schedule_expr(),
            (Some("0 * * * *".to_owned()), None)
        );
        state.schedule_cron = "@once:60".to_owned();
        assert_eq!(state.parse_schedule_expr(), (None, Some(60)));
    }

    #[test]
    fn subagents_and_pending_learn_state_lifecycle() {
        let mut state = AntigravityDeskState::default();
        state.subagents.push(SubagentDto {
            conversation_id: "sa-abc123".to_owned(),
            type_name: "research".to_owned(),
            role: "Scout".to_owned(),
            state: "running".to_owned(),
            workspace_mode: "inherit".to_owned(),
            inbox_len: 1,
            created_ns: 0,
        });
        assert_eq!(state.subagents.len(), 1);
        state.pending_learn = Some(LearnDraftResp {
            kind: "rule".to_owned(),
            slug: "demo".to_owned(),
            target_rel_path: ".agents/rules/demo.md".to_owned(),
            markdown: "# Demo\n\nKeep checks green.\n".to_owned(),
            content_sha256_hex: "a".repeat(64),
            redaction_count: 0,
        });
        assert!(state.pending_learn.is_some());
        state.pending_learn = None;
        assert!(state.pending_learn.is_none());
    }

    #[test]
    fn question_card_attachments_cyclers_and_settings_sync()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = AntigravityDeskState::default();

        // Single-select question card flow.
        state.open_question(
            "Choose strategy",
            vec!["Alpha".to_owned(), "Beta".to_owned()],
            false,
        );
        state.toggle_question_option(0);
        state.toggle_question_option(1);
        let ans = state.submit_pending_question().unwrap_or_default();
        assert!(ans.contains("Beta"));
        assert!(!ans.contains("Alpha"));
        assert!(state.pending_question.is_none());

        // Multi-select question card flow.
        state.open_question(
            "Select checks",
            vec!["fmt".to_owned(), "clippy".to_owned()],
            true,
        );
        state.toggle_question_option(0);
        state.toggle_question_option(1);
        let multi = state.submit_pending_question().unwrap_or_default();
        assert!(multi.contains("fmt, clippy"));

        // Model & thinking cyclers.
        assert_eq!(state.cycle_model(), "gemini-4-neon");
        assert_eq!(state.cycle_thinking_level(), "xhigh");

        // Workspace-confined attachment + symlink rejection.
        let base = std::env::temp_dir().join(format!("srx-ui-att-{}", std::process::id()));
        std::fs::create_dir_all(&base)?;
        std::fs::write(base.join("demo.png"), b"fake-png-bytes")?;
        let att = state.attach_workspace_file(&base, "demo.png")?;
        assert_eq!(att.mime_type, "image/png");
        assert_eq!(att.blake3_hex.len(), 64);
        assert!(state.attach_workspace_file(&base, "../escape.txt").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("demo.png"), base.join("link.png"))?;
            assert!(state.attach_workspace_file(&base, "link.png").is_err());
        }
        assert!(
            state
                .attach_workspace_file(&base, "demo\u{202E}.png")
                .is_err()
        );
        for idx in 1..MAX_CHAT_ATTACHMENTS {
            let name = format!("f{idx}.txt");
            std::fs::write(base.join(&name), format!("body-{idx}"))?;
            let _ = state.attach_workspace_file(&base, &name)?;
        }
        std::fs::write(base.join("overflow.txt"), b"overflow")?;
        assert!(state.attach_workspace_file(&base, "overflow.txt").is_err());
        let _ = std::fs::remove_dir_all(&base);

        // Settings DTO roundtrip sync.
        let dto = AntigravitySettingsDto {
            active_model: "gemini-4-carbon".to_owned(),
            thinking_level: "medium".to_owned(),
            preset: "strict".to_owned(),
            sandbox_enabled: true,
            non_workspace_file_access: "deny".to_owned(),
            internet_access: "deny".to_owned(),
            notifications_enabled: false,
            keep_awake: true,
            command_allowlist: vec!["cargo".to_owned()],
            command_denylist: vec!["rm".to_owned()],
            browser_allowlist: vec!["example.com".to_owned()],
            ..AntigravitySettingsDto::default()
        };
        state.apply_settings_dto(&dto);
        let req = state.to_settings_update_req(false);
        assert_eq!(req.active_model.as_deref(), Some("gemini-4-carbon"));
        assert_eq!(req.thinking_level.as_deref(), Some("medium"));
        assert_eq!(req.preset.as_deref(), Some("strict"));
        assert_eq!(req.non_workspace_file_access.as_deref(), Some("deny"));
        assert_eq!(req.browser_allowlist, Some(vec!["example.com".to_owned()]));
        Ok(())
    }

    #[test]
    fn phase6_workflows_five_mentions_and_settings_scope() {
        let mut state = AntigravityDeskState::default();
        for cmd in ["/goal", "/grill-me", "/teamwork", "/boost", "/learn"] {
            state.chat_composer.input = format!("{cmd} test task");
            let msg = state.submit_chat_composer();
            assert!(msg.contains(cmd), "unexpected status: {msg}");
        }
        state.threads.push(ThreadRecord {
            id: "t1".to_owned(),
            title: "auth-fix".to_owned(),
            provider: "local".to_owned(),
            model: "local-default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Local,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 0,
            queued_count: 0,
            created_ns: 0,
            updated_ns: 0,
        });
        state
            .customizations
            .rules
            .push(srx_proto::CustomizationEntryDto {
                name: "always".to_owned(),
                path: ".agents/rules/always.md".to_owned(),
                scope: "workspace".to_owned(),
                trigger: Some("always_on".to_owned()),
                enabled: true,
            });
        state
            .customizations
            .mcp_servers
            .push(srx_proto::CustomizationEntryDto {
                name: "docs".to_owned(),
                path: ".agents/mcp_config.json".to_owned(),
                scope: "workspace".to_owned(),
                trigger: None,
                enabled: true,
            });
        state.subagents.push(SubagentDto {
            conversation_id: "sa-1".to_owned(),
            type_name: "research".to_owned(),
            role: "Scout".to_owned(),
            state: "running".to_owned(),
            workspace_mode: "inherit".to_owned(),
            inbox_len: 0,
            created_ns: 0,
        });

        let files = vec!["src/main.rs".to_owned()];
        state.chat_composer.input = "@main".to_owned();
        assert!(
            state
                .chat_typeahead(&files)
                .iter()
                .any(|x| x == "@src/main.rs")
        );
        state.chat_composer.input = "@conv:auth".to_owned();
        assert!(
            state
                .chat_typeahead(&files)
                .iter()
                .any(|x| x == "@conv:auth-fix")
        );
        state.chat_composer.input = "@term:sa".to_owned();
        assert!(
            state
                .chat_typeahead(&files)
                .iter()
                .any(|x| x == "@term:sa-1")
        );
        state.chat_composer.input = "@rule:alw".to_owned();
        assert!(
            state
                .chat_typeahead(&files)
                .iter()
                .any(|x| x == "@rule:always")
        );
        state.chat_composer.input = "@mcp:doc".to_owned();
        assert!(
            state
                .chat_typeahead(&files)
                .iter()
                .any(|x| x == "@mcp:docs")
        );

        state.settings_project_scoped = true;
        let req = state.to_settings_update_req(false);
        assert!(req.project_scoped);
        assert!(!req.trusted_workspace);
    }

    #[test]
    fn short_session_id_prefix_respects_utf8_char_boundaries() {
        assert_eq!(short_session_id_prefix("abcdef123456"), "abcdef12");
        assert_eq!(short_session_id_prefix("short"), "short");
        // Multi-byte UTF-8 spans byte index 8 ("🚀" = 4 bytes, "é" = 2 bytes -> 4 + 2 + 4 = 10).
        assert_eq!(short_session_id_prefix("🚀é🚀tail"), "🚀é");
    }
}
