//! OpenCode Desktop parity state and pure-Rust helpers for `srx-ui`.
//!
//! Zero `libwebkit*`, `libgtk*`, `WebView2`, or `libssl*` linkage.

use crate::antigravity::{ChangeProvenance, PendingQuestionCard, ThreadCard, ThreadForkRecord};
use crate::zed_ai::AgentProfileKind;
use sha2::{Digest, Sha256};
use srx_editor::KeymapMode;
use srx_kit::{
    BreakpointClass, ChatComposerState, ChatMode, ContextAuditSnapshot, MediaAttachment,
    SurfaceError, ThreadCardKind, WorkspaceMode,
};
use srx_policy::hub::sha256_hex_lower;
use srx_proto::{
    ChangeId, ChatInboxItemDto, ChatNodeRecord, ChatSessionRecord, CustomizationListResp,
    DiffCommentRecord, InboxDeliveryMode, LearnDraftResp, MachineRecord, SubagentDto,
    ThreadCheckpointRecord, ThreadQueueItem, ThreadRecord, WorktreePrDraftResp,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path};

/// Maximum warm session snapshots retained in the desktop LRU cache (`design/opencode.md`).
pub const SESSION_DETAIL_LRU_CAPACITY: usize = 4;
/// Maximum pinned sessions retained in [`OpenCodeDeskState::pinned_ids`].
pub const MAX_PINNED_SESSIONS: usize = 64;
/// Maximum `@mention` tokens extracted by [`OpenCodeDeskState::parse_at_mentions`].
pub const MAX_AT_MENTIONS: usize = 32;
const MAX_PIN_ID_BYTES: usize = 128;
const MAX_MENTION_BYTES: usize = 256;
const MAX_CHAT_HISTORY: usize = 128;
const MAX_BTW_HISTORY: usize = 64;
const MAX_PROVENANCE_ENTRIES: usize = 512;
const MAX_THREAD_FORKS: usize = 64;
const MAX_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
const MODEL_CYCLE: &[&str] = &[
    "local-default",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-4-hydrogen",
];
const THINKING_CYCLE: &[&str] = &["low", "medium", "high", "xhigh"];

/// Compact diff review summary cached alongside a session snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedReviewSummary {
    pub worktree_id: String,
    pub file_count: usize,
    pub added_lines: u32,
    pub removed_lines: u32,
    pub hunk_count: u32,
}

/// One warm in-memory session snapshot held inside [`OpenCodeDeskState`]'s 4-entry LRU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSessionSnapshot {
    pub session_id: String,
    pub change_id: String,
    pub nodes: Vec<ChatNodeRecord>,
    pub review_summary: Option<CachedReviewSummary>,
}

/// All 14 OpenCode Desktop settings categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenCodeSettingsPage {
    General,
    Appearance,
    Providers,
    Models,
    Agents,
    Permissions,
    Timeline,
    Shortcuts,
    Servers,
    Worktrees,
    Mcp,
    Notifications,
    Secrets,
    About,
}

impl OpenCodeSettingsPage {
    /// Returns every settings page in sidebar display order.
    pub const ALL: [Self; 14] = [
        Self::General,
        Self::Appearance,
        Self::Providers,
        Self::Models,
        Self::Agents,
        Self::Permissions,
        Self::Timeline,
        Self::Shortcuts,
        Self::Servers,
        Self::Worktrees,
        Self::Mcp,
        Self::Notifications,
        Self::Secrets,
        Self::About,
    ];

    /// Returns the stable lowercase single-word slug for UI selectors.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Appearance => "appearance",
            Self::Providers => "providers",
            Self::Models => "models",
            Self::Agents => "agents",
            Self::Permissions => "permissions",
            Self::Timeline => "timeline",
            Self::Shortcuts => "shortcuts",
            Self::Servers => "servers",
            Self::Worktrees => "worktrees",
            Self::Mcp => "mcp",
            Self::Notifications => "notifications",
            Self::Secrets => "secrets",
            Self::About => "about",
        }
    }

    /// Returns the short ASD-STE100 sidebar label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Appearance => "Appearance",
            Self::Providers => "Providers",
            Self::Models => "Models",
            Self::Agents => "Agents",
            Self::Permissions => "Permissions",
            Self::Timeline => "Timeline",
            Self::Shortcuts => "Shortcuts",
            Self::Servers => "Servers",
            Self::Worktrees => "Worktrees",
            Self::Mcp => "MCP",
            Self::Notifications => "Notifications",
            Self::Secrets => "Secrets",
            Self::About => "About",
        }
    }

    /// Returns a concise category description shown in the settings detail header.
    pub const fn description(self) -> &'static str {
        match self {
            Self::General => "Locale, startup behavior, and safe default workspace options.",
            Self::Appearance => {
                "Theme family, font size, CVD-safe palette, and compact breakpoint."
            }
            Self::Providers => "Curated 42-provider offline catalog with OS-keychain references.",
            Self::Models => "Favorites, recents, reasoning effort, and 20% compaction buffer.",
            Self::Agents => "Build, Plan, General, and Explore modes with custom role overrides.",
            Self::Permissions => {
                "Ordered allow/ask/deny rules and Cedar repo -> user -> org policy."
            }
            Self::Timeline => "Two-phase shadow-Git revert, thinking blocks, and tool metadata.",
            Self::Shortcuts => "Prompt send shortcut, keymap mode, and palette bindings.",
            Self::Servers => "Local srxd control plane plus SSH, WSL, and Iroh remote machines.",
            Self::Worktrees => "Shadow-Git snapshot 2 MiB cap and per-worktree isolation.",
            Self::Mcp => "MCP server lifecycle, tool grants, and WASI 0.3 plugin slots.",
            Self::Notifications => "Desktop alerts, push relay status, and voice safety gate.",
            Self::Secrets => "OS keyring storage with zero plaintext SQLite or PEM files.",
            Self::About => "Version, test posture, and privacy-safe .srxcap offline export.",
        }
    }
}

/// Diff review presentation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffViewMode {
    Unified,
    Split,
}

impl DiffViewMode {
    /// Toggles between `Unified` and `Split`.
    pub const fn toggle(self) -> Self {
        match self {
            Self::Unified => Self::Split,
            Self::Split => Self::Unified,
        }
    }

    /// Returns the short display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unified => "Unified",
            Self::Split => "Split",
        }
    }
}

/// Reasoning effort preference for supported models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    Max,
}

impl ReasoningEffort {
    /// Cycles through `Low -> Medium -> High -> Max`.
    pub const fn cycle(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High => Self::Max,
            Self::Max => Self::Low,
        }
    }

    /// Returns the lowercase wire/display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Max => "max",
        }
    }
}

/// One ordered permission rule summary displayed in Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRuleSummary {
    pub action: String,
    pub resource: String,
    pub effect: String,
}

/// Canonical 42-provider offline catalog tuples: `(id, category, capabilities)`.
pub const CANONICAL_PROVIDERS: &[(&str, &str, &str)] = &[
    ("anthropic", "Cloud Frontier", "tools · vision · reasoning"),
    ("openai", "Cloud Frontier", "tools · vision · reasoning"),
    ("google", "Cloud Frontier", "tools · vision · reasoning"),
    ("google-vertex", "Enterprise Cloud", "tools · vision · iam"),
    ("xai", "Cloud Frontier", "tools · reasoning"),
    ("deepseek", "Cloud Frontier", "tools · reasoning"),
    ("mistral", "Cloud Frontier", "tools · vision"),
    ("qwen", "Cloud Frontier", "tools · reasoning"),
    ("meta-llama", "Cloud Frontier", "tools"),
    ("amazon-bedrock", "Enterprise Cloud", "tools · vision · iam"),
    ("azure-openai", "Enterprise Cloud", "tools · vision · iam"),
    ("azure-ai-foundry", "Enterprise Cloud", "tools · iam"),
    ("cohere", "Cloud Frontier", "tools · rag"),
    ("groq", "Fast Inference", "tools"),
    ("cerebras", "Fast Inference", "tools"),
    ("verda", "Fast Inference", "tools"),
    ("fireworks", "Fast Inference", "tools · vision"),
    ("together", "Fast Inference", "tools · vision"),
    ("openrouter", "Router", "tools · vision · reasoning"),
    ("perplexity", "Search", "web · reasoning"),
    ("nvidia-nim", "Enterprise Cloud", "tools · vision"),
    ("huggingface", "Router", "tools"),
    ("replicate", "Fast Inference", "tools"),
    ("deepinfra", "Fast Inference", "tools"),
    ("sambanova", "Fast Inference", "tools"),
    ("hyperbolic", "Fast Inference", "tools"),
    ("nebius", "Fast Inference", "tools"),
    ("chutes", "Fast Inference", "tools"),
    ("baseten", "Enterprise Cloud", "tools"),
    ("novita", "Fast Inference", "tools"),
    ("moonshot", "Cloud Frontier", "tools · reasoning"),
    ("zhipu", "Cloud Frontier", "tools · vision"),
    ("minimax", "Cloud Frontier", "tools · reasoning"),
    ("yi", "Cloud Frontier", "tools"),
    ("ollama", "Local Airgap", "tools · airgap"),
    ("llama-cpp", "Local Airgap", "tools · airgap"),
    ("mlx-lm", "Local Airgap", "tools · airgap"),
    ("lm-studio", "Local Airgap", "tools · airgap"),
    ("vllm", "Local Airgap", "tools · airgap"),
    ("opencode-zen", "Router", "tools · vision · reasoning"),
    ("opencode-go", "Router", "tools · reasoning"),
    ("gateway", "Router", "tools · policy-gated"),
];

/// All 16 OpenCode slash commands supported across Sharbh surfaces.
pub const OPEN_CODE_SLASH_COMMANDS: &[(&str, &str)] = &[
    ("/new", "Create a durable chat session"),
    ("/compact", "Compact older turns with 20% buffer"),
    ("/undo", "Revert the last turn via shadow Git"),
    ("/redo", "Restore the reverted turn"),
    ("/btw", "Ask a read-only side question"),
    ("/models", "Select from 42 offline providers"),
    ("/agent", "Switch Build / Plan / General / Explore"),
    ("/themes", "Switch color theme (36 JSON + 10 Sharbh)"),
    ("/sessions", "List, search, or resume sessions"),
    ("/pins", "Toggle or reorder pinned sessions"),
    ("/review", "Open diff review and inline comments"),
    ("/machines", "Switch local, SSH, WSL, or Iroh host"),
    ("/pair", "Generate expiring mobile QR ticket"),
    ("/voice", "Toggle local safety-gated dictation"),
    ("/settings", "Open the 14-category Settings hub"),
    ("/export", "Export secret-sanitized session JSON"),
];

const DX_TIPS: &[&str] = &[
    "Tip: Use Steer mode to inject guidance at the next safe tool boundary.",
    "Tip: Use /btw to ask read-only questions without changing chat history.",
    "Tip: Stage a shadow-Git revert to preview rollback before you commit it.",
    "Tip: Pin sessions to keep identical order across Desktop, Web, and Mobile.",
    "Tip: Store provider credentials only as keychain:// references, never raw keys.",
];

/// Full 14-category OpenCode Desktop settings model.
#[derive(Debug, Clone)]
pub struct OpenCodeSettingsState {
    pub active_page: OpenCodeSettingsPage,
    pub locale: String,
    pub startup_mode: String,
    pub theme_slug: String,
    pub font_size_px: u16,
    pub cvd_safe: bool,
    pub narrow_breakpoint_px: u32,
    pub favorite_models: Vec<String>,
    pub recent_models: Vec<String>,
    pub reasoning_effort: ReasoningEffort,
    pub compaction_buffer_pct: u8,
    pub two_phase_revert: bool,
    pub diff_mode: DiffViewMode,
    pub send_shortcut: String,
    pub permission_rules: Vec<PermissionRuleSummary>,
    pub notifications_enabled: bool,
    pub voice_safety_gate: bool,
    pub diagnostics_status: String,
}

impl Default for OpenCodeSettingsState {
    fn default() -> Self {
        Self {
            active_page: OpenCodeSettingsPage::General,
            locale: "en-US".to_owned(),
            startup_mode: "thread-first".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            font_size_px: 13,
            cvd_safe: false,
            narrow_breakpoint_px: 768,
            favorite_models: vec![
                "claude-sonnet-4".to_owned(),
                "gpt-5".to_owned(),
                "gemini-2.5-pro".to_owned(),
            ],
            recent_models: vec!["claude-sonnet-4".to_owned(), "qwen3-coder-plus".to_owned()],
            reasoning_effort: ReasoningEffort::Medium,
            compaction_buffer_pct: 20,
            two_phase_revert: true,
            diff_mode: DiffViewMode::Unified,
            send_shortcut: "Mod+Enter".to_owned(),
            permission_rules: vec![
                PermissionRuleSummary {
                    action: "shell.run".to_owned(),
                    resource: "git status *".to_owned(),
                    effect: "allow".to_owned(),
                },
                PermissionRuleSummary {
                    action: "shell.run".to_owned(),
                    resource: "git push --force *".to_owned(),
                    effect: "deny".to_owned(),
                },
                PermissionRuleSummary {
                    action: "file.write".to_owned(),
                    resource: "workspace/**".to_owned(),
                    effect: "ask".to_owned(),
                },
            ],
            notifications_enabled: true,
            voice_safety_gate: true,
            diagnostics_status: "ready (.srxcap v1 offline export, secret-scrubbed)".to_owned(),
        }
    }
}

/// Unified OpenCode Desktop interactive workbench state (`Chat`, `Inbox`, `Pins`, `DiffComments`,
/// `CommandPalette`, `Voice`, `Machines`, `ProviderConnect`, `Settings`, and responsive drawer).
#[derive(Debug, Clone)]
pub struct OpenCodeDeskState {
    pub sessions: Vec<ChatSessionRecord>,
    pub active_session_id: Option<String>,
    pub session_query: String,
    pub show_archived: bool,
    pub rename_composer_open: bool,
    pub rename_draft: String,
    pub move_composer_open: bool,
    pub move_draft: String,
    pub last_export_json: Option<String>,
    pub archived_session_ids: BTreeSet<String>,
    pub nodes: Vec<ChatNodeRecord>,
    pub inbox: Vec<ChatInboxItemDto>,
    pub pinned_ids: Vec<String>,
    pub composer_text: String,
    pub delivery_mode: InboxDeliveryMode,
    pub agent_mode: String,
    pub selected_model: String,
    pub model_add_draft: String,
    pub btw_question: String,
    pub btw_answer: Option<String>,
    pub timeline_find: String,
    pub diff_comments: Vec<DiffCommentRecord>,
    pub resolved_comment_ids: BTreeSet<String>,
    pub diff_comment_composer_open: bool,
    pub diff_comment_draft: String,
    pub diff_comment_target_path: String,
    pub diff_comment_target_line: u32,
    pub machines: Vec<MachineRecord>,
    pub machine_add_draft: String,
    pub auth_accounts: Vec<srx_proto::AuthAccountSummaryDto>,
    pub auth_add_draft: String,
    pub host_discovery: Option<srx_proto::HostDiscoveryStatusResp>,
    pub host_usage_rollup: Option<srx_proto::HostUsageRollupResp>,
    pub command_palette_open: bool,
    pub command_palette_query: String,
    pub settings_open: bool,
    pub settings: OpenCodeSettingsState,
    pub revert_staged: bool,
    pub show_thinking: bool,
    pub show_tool_metadata: bool,
    pub dx_tip_index: usize,
    pub voice_status: String,
    pub keymap_mode: KeymapMode,
    pub workspace_mode: WorkspaceMode,
    pub breakpoint: BreakpointClass,
    pub context_snapshot: Option<ContextAuditSnapshot>,
    pub last_pair_qr_uri: Option<String>,
    pub lru_sessions: VecDeque<CachedSessionSnapshot>,
    pub active_change_id: Option<String>,
    pub mutations_locked_until_refresh: bool,
    pub agent_profile: AgentProfileKind,
    pub chat_composer: ChatComposerState,
    /// Per-session prompts that failed before srxd accepted them, kept so the text
    /// returns to its own session when the composer is free again.
    pub pending_prompt_drafts: BTreeMap<String, String>,
    pub chat_messages: Vec<String>,
    pub thread_cards: Vec<ThreadCard>,
    pub selected_turn_id: Option<u64>,
    pub provenance: Vec<ChangeProvenance>,
    pub thread_forks: Vec<ThreadForkRecord>,
    next_turn_id: u64,
    next_fork_id: u64,
    pub btw_drawer: Vec<String>,
    pub btw_drawer_open: bool,
    pub pending_learn: Option<LearnDraftResp>,
    pub pending_question: Option<PendingQuestionCard>,
    pub subagents: Vec<SubagentDto>,
    pub threads: Vec<ThreadRecord>,
    pub active_thread_id: Option<String>,
    pub thread_provider_filter: String,
    pub thread_queue: Vec<ThreadQueueItem>,
    pub thread_checkpoints: Vec<ThreadCheckpointRecord>,
    pub last_pr_draft: Option<WorktreePrDraftResp>,
}

impl Default for OpenCodeDeskState {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            active_session_id: None,
            session_query: String::new(),
            show_archived: false,
            rename_composer_open: false,
            rename_draft: String::new(),
            move_composer_open: false,
            move_draft: String::new(),
            last_export_json: None,
            archived_session_ids: BTreeSet::new(),
            nodes: Vec::new(),
            inbox: Vec::new(),
            pinned_ids: Vec::new(),
            composer_text: String::new(),
            delivery_mode: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            selected_model: "claude-sonnet-4".to_owned(),
            model_add_draft: String::new(),
            btw_question: String::new(),
            btw_answer: None,
            timeline_find: String::new(),
            diff_comments: Vec::new(),
            resolved_comment_ids: BTreeSet::new(),
            diff_comment_composer_open: false,
            diff_comment_draft: String::new(),
            diff_comment_target_path: String::new(),
            diff_comment_target_line: 1,
            machines: Vec::new(),
            machine_add_draft: String::new(),
            auth_accounts: Vec::new(),
            auth_add_draft: String::new(),
            host_discovery: None,
            host_usage_rollup: None,
            command_palette_open: false,
            command_palette_query: String::new(),
            settings_open: false,
            settings: OpenCodeSettingsState::default(),
            revert_staged: false,
            show_thinking: false,
            show_tool_metadata: true,
            dx_tip_index: 0,
            voice_status: "idle (local safety gate active)".to_owned(),
            keymap_mode: KeymapMode::default(),
            workspace_mode: WorkspaceMode::ThreadFirst,
            breakpoint: BreakpointClass::Expanded,
            context_snapshot: None,
            last_pair_qr_uri: None,
            lru_sessions: VecDeque::new(),
            active_change_id: None,
            mutations_locked_until_refresh: false,
            agent_profile: AgentProfileKind::Write,
            chat_composer: ChatComposerState::default(),
            pending_prompt_drafts: BTreeMap::new(),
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
            pending_learn: None,
            pending_question: None,
            subagents: Vec::new(),
            threads: Vec::new(),
            active_thread_id: None,
            thread_provider_filter: "all".to_owned(),
            thread_queue: Vec::new(),
            thread_checkpoints: Vec::new(),
            last_pr_draft: None,
        }
    }
}

impl OpenCodeDeskState {
    /// Updates responsive drawer breakpoint from viewport pixel width (`FF-070`).
    pub fn update_viewport_width(&mut self, width_px: u32) {
        self.breakpoint = BreakpointClass::from_width_px(width_px);
    }

    /// Toggles `session_id` in the local pinned list and returns the new ordered IDs.
    pub fn toggle_pin_local(&mut self, session_id: &str) -> Vec<String> {
        if session_id
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return self.pinned_ids.clone();
        }
        let clean = session_id.trim();
        if let Some(pos) = self
            .pinned_ids
            .iter()
            .position(|id| id == session_id || id == clean)
        {
            self.pinned_ids.remove(pos);
        } else if !clean.is_empty()
            && clean.chars().count() <= MAX_PIN_ID_BYTES
            && !clean.chars().any(char::is_whitespace)
            && self.pinned_ids.len() < MAX_PINNED_SESSIONS
            && !self.pinned_ids.iter().any(|id| id == clean)
        {
            self.pinned_ids.push(clean.to_owned());
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position earlier (`DrawerPinDrag` parity).
    pub fn move_pin_up(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos > 0
        {
            self.pinned_ids.swap(pos - 1, pos);
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position later (`DrawerPinDrag` parity).
    pub fn move_pin_down(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos + 1 < self.pinned_ids.len()
        {
            self.pinned_ids.swap(pos, pos + 1);
        }
        self.pinned_ids.clone()
    }

    /// Replaces pin order using explicit drag indices, deduplicating safely.
    pub fn reorder_pins(&mut self, from_idx: usize, to_idx: usize) -> Vec<String> {
        if from_idx < self.pinned_ids.len() && to_idx < self.pinned_ids.len() {
            let item = self.pinned_ids.remove(from_idx);
            self.pinned_ids.insert(to_idx, item);
        }
        self.pinned_ids.clone()
    }

    /// Toggles archive state for a session ID.
    pub fn toggle_archive_session(&mut self, session_id: &str) -> bool {
        if self.archived_session_ids.contains(session_id) {
            self.archived_session_ids.remove(session_id);
            false
        } else {
            self.archived_session_ids.insert(session_id.to_owned());
            true
        }
    }

    /// Returns sessions matching `session_query`, respecting `show_archived`, with pinned sessions first.
    pub fn filtered_sessions(&self) -> Vec<&ChatSessionRecord> {
        let q = self.session_query.trim().to_ascii_lowercase();
        let mut pinned = Vec::new();
        let mut unpinned = Vec::new();
        for s in &self.sessions {
            let archived = s.archived || self.archived_session_ids.contains(&s.session_id);
            let matches = if q.is_empty() {
                self.show_archived || !archived
            } else {
                s.session_id.to_ascii_lowercase().contains(&q)
                    || s.title.to_ascii_lowercase().contains(&q)
                    || s.repo_id.to_ascii_lowercase().contains(&q)
                    || s.agent_mode.to_ascii_lowercase().contains(&q)
                    || s.egress_tier.to_ascii_lowercase().contains(&q)
            };
            if !matches {
                continue;
            }
            if let Some(pin_pos) = self.pinned_ids.iter().position(|id| id == &s.session_id) {
                pinned.push((pin_pos, s));
            } else {
                unpinned.push(s);
            }
        }
        pinned.sort_by_key(|(pos, _)| *pos);
        pinned.into_iter().map(|(_, s)| s).chain(unpinned).collect()
    }

    /// Sanitizes a workspace-relative path for a hash-anchored diff comment.
    pub fn sanitize_diff_comment_path(raw: &str) -> Option<String> {
        if raw
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return None;
        }
        let mut trimmed = raw.trim();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        if trimmed.is_empty()
            || trimmed.chars().count() > 512
            || trimmed.starts_with('/')
            || trimmed.contains('\0')
            || trimmed.contains('\\')
        {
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

    /// Sanitizes a session title by stripping control/BiDi chars, scrubbing secrets, and capping at 120 chars.
    pub fn sanitize_session_title(raw: &str) -> Option<String> {
        use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
        let stripped: String = raw
            .chars()
            .filter(|&c| !c.is_control() && !srx_policy::is_invisible_format(c))
            .collect();
        let (redacted, _) = LinearSecretMatcher::new().redact(stripped.trim());
        let trimmed = redacted.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed.chars().take(120).collect())
    }

    /// Validates a remote machine spec (`ssh` / `wsl` / `relay` / `iroh`), blocking option injection and BiDi chars.
    pub fn validate_machine_spec(
        label: &str,
        transport: &str,
        host: &str,
    ) -> Option<(String, String, String)> {
        let has_bad = |s: &str| {
            s.chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        };
        if has_bad(label) || has_bad(transport) || has_bad(host) {
            return None;
        }
        let label = label.trim();
        let transport = transport.trim().to_ascii_lowercase();
        let host = host.trim();
        if label.is_empty()
            || label.len() > 64
            || label.starts_with('-')
            || !matches!(transport.as_str(), "ssh" | "wsl" | "relay" | "iroh")
            || host.is_empty()
            || host.len() > 128
            || host.starts_with('-')
            || host.chars().any(char::is_whitespace)
        {
            return None;
        }
        Some((label.to_owned(), transport, host.to_owned()))
    }

    /// Validates an OS-keychain reference (`keychain://...`), rejecting raw secrets fail-closed.
    pub fn validate_keychain_ref(raw: &str) -> Option<String> {
        if raw
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return None;
        }
        let trimmed = raw.trim();
        let suffix = trimmed.strip_prefix("keychain://")?;
        if suffix.is_empty()
            || trimmed.len() > 160
            || trimmed.contains("..")
            || trimmed.chars().any(char::is_whitespace)
        {
            return None;
        }
        let (svc, acct) = suffix.split_once('/')?;
        if svc.is_empty() || acct.is_empty() || acct.contains('/') {
            return None;
        }
        Some(trimmed.to_owned())
    }

    /// Sanitizes a repository or account identifier, rejecting traversal, slashes, leading `-`, and BiDi chars.
    pub fn sanitize_repo_id(raw: &str) -> Option<String> {
        if raw
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 96
            || trimmed.starts_with('-')
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.chars().any(char::is_whitespace)
        {
            return None;
        }
        Some(trimmed.to_owned())
    }

    /// Parses an inline `Add Machine` draft (`<label> <ssh|wsl|relay|iroh> <host>`).
    pub fn parse_machine_add_draft(draft: &str) -> Option<(String, String, String)> {
        let parts: Vec<&str> = draft.split_whitespace().collect();
        match parts.as_slice() {
            [label, transport, host] => Self::validate_machine_spec(label, transport, host),
            _ => None,
        }
    }

    /// Parses an inline `Add Keychain Ref` draft (`<provider> <label> <keychain://...>`).
    pub fn parse_auth_add_draft(draft: &str) -> Option<(String, String, String)> {
        let parts: Vec<&str> = draft.split_whitespace().collect();
        match parts.as_slice() {
            [provider, label, kref] => Some((
                Self::sanitize_repo_id(provider)?,
                Self::sanitize_repo_id(label)?,
                Self::validate_keychain_ref(kref)?,
            )),
            _ => None,
        }
    }

    /// Toggles resolved state for one hash-anchored diff comment.
    pub fn toggle_resolve_comment(&mut self, annotation_id: &str) -> bool {
        if self.resolved_comment_ids.contains(annotation_id) {
            self.resolved_comment_ids.remove(annotation_id);
            false
        } else {
            self.resolved_comment_ids.insert(annotation_id.to_owned());
            true
        }
    }

    /// Returns all 16 OpenCode slash commands.
    pub const fn slash_commands() -> &'static [(&'static str, &'static str)] {
        OPEN_CODE_SLASH_COMMANDS
    }

    /// Filters slash commands by case-insensitive prefix or description match.
    pub fn filter_slash_commands(prefix: &str) -> Vec<(&'static str, &'static str)> {
        let q = prefix.trim().to_ascii_lowercase();
        OPEN_CODE_SLASH_COMMANDS
            .iter()
            .copied()
            .filter(|(cmd, desc)| {
                q.is_empty()
                    || cmd.to_ascii_lowercase().contains(&q)
                    || desc.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Extracts `@mention` file/symbol tokens from composer text.
    pub fn parse_at_mentions(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for token in text.split_whitespace() {
            if out.len() >= MAX_AT_MENTIONS {
                break;
            }
            if let Some(rest) = token.strip_prefix('@') {
                let cleaned = rest.trim_end_matches([',', '.', ';', ':', ')', ']']);
                if !cleaned.is_empty()
                    && cleaned.len() <= MAX_MENTION_BYTES
                    && !cleaned
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                    && !out.iter().any(|existing| existing == cleaned)
                {
                    out.push(cleaned.to_owned());
                }
            }
        }
        out
    }

    /// Returns the active contextual DX tip.
    pub fn current_dx_tip(&self) -> &'static str {
        DX_TIPS[self.dx_tip_index % DX_TIPS.len()]
    }

    /// Advances to the next DX tip.
    pub fn next_dx_tip(&mut self) -> &'static str {
        self.dx_tip_index = (self.dx_tip_index + 1) % DX_TIPS.len();
        self.current_dx_tip()
    }

    /// Cycles the compaction buffer through `10 -> 15 -> 20 -> 30` percent.
    pub fn cycle_compaction_buffer(&mut self) -> u8 {
        self.settings.compaction_buffer_pct = match self.settings.compaction_buffer_pct {
            10 => 15,
            15 => 20,
            20 => 30,
            _ => 10,
        };
        self.settings.compaction_buffer_pct
    }

    /// Toggles the prompt send shortcut between `Mod+Enter` and `Enter`.
    pub fn toggle_send_shortcut(&mut self) -> &str {
        if self.settings.send_shortcut == "Mod+Enter" {
            self.settings.send_shortcut = "Enter".to_owned();
        } else {
            self.settings.send_shortcut = "Mod+Enter".to_owned();
        }
        &self.settings.send_shortcut
    }

    /// Applies a host discovery snapshot monotonically by `discovery_epoch`.
    pub fn apply_host_discovery(&mut self, resp: srx_proto::HostDiscoveryStatusResp) -> bool {
        let should_apply = self
            .host_discovery
            .as_ref()
            .is_none_or(|cur| resp.discovery_epoch >= cur.discovery_epoch);
        if !should_apply {
            return false;
        }
        self.host_discovery = Some(resp);
        true
    }

    /// Applies an opt-in offline usage rollup snapshot monotonically by `rollup_epoch` or `enabled` change.
    pub fn apply_host_usage_rollup(&mut self, resp: srx_proto::HostUsageRollupResp) -> bool {
        let should_apply = self
            .host_usage_rollup
            .as_ref()
            .is_none_or(|cur| cur.enabled != resp.enabled || resp.rollup_epoch >= cur.rollup_epoch);
        if !should_apply {
            return false;
        }
        self.host_usage_rollup = Some(resp);
        true
    }

    /// Returns a turn-one recovery banner when zero active accounts are ready to use.
    #[must_use]
    pub fn host_discovery_recovery_banner(&self) -> Option<String> {
        if !self.auth_accounts.is_empty() {
            return None;
        }
        let snap = self.host_discovery.as_ref()?;
        let has_active = snap.accounts.iter().any(|a| {
            matches!(
                a.observed,
                srx_proto::ObservedState::ActiveLocal | srx_proto::ObservedState::Promoted
            ) && a.verdict == srx_proto::PolicyVerdict::Allowed
        });
        if has_active {
            return None;
        }
        if snap.accounts.is_empty() {
            Some(
                "No active accounts detected. Run `srx auth activate <fp> --ring <local|org_zdr|personal>` or set an allowlisted API key env var."
                    .to_owned(),
            )
        } else {
            Some(
                "Detected local CLI footprints need activation or `srx wrap`. Run `srx auth activate <fp> --ring <local|org_zdr|personal>`."
                    .to_owned(),
            )
        }
    }

    /// Returns display rows for the active [`OpenCodeSettingsPage`].
    pub fn settings_detail_rows(&self, page: OpenCodeSettingsPage) -> Vec<String> {
        let s = &self.settings;
        match page {
            OpenCodeSettingsPage::General => vec![
                format!("Locale: {}", s.locale),
                format!("Startup mode: {}", s.startup_mode),
                format!("Active agent mode: {}", self.agent_mode),
                format!("Delivery mode: {:?}", self.delivery_mode),
            ],
            OpenCodeSettingsPage::Appearance => vec![
                format!("Theme slug: {}", s.theme_slug),
                format!("Font size: {} px", s.font_size_px),
                format!("CVD-safe palette: {}", s.cvd_safe),
                format!(
                    "Narrow breakpoint: <{} px (current: {:?})",
                    s.narrow_breakpoint_px, self.breakpoint
                ),
            ],
            OpenCodeSettingsPage::Providers => {
                let mut rows = Vec::new();
                if let Some(ref snap) = self.host_discovery {
                    let d = &snap.defaults;
                    let git_state = if d.git_user_name.is_some() || d.git_user_email.is_some() {
                        "present"
                    } else {
                        "none"
                    };
                    rows.push(format!(
                        "Shadow Defaults (HostDetected): stage={:?} | epoch={} | PATH={} | git={} | ssh_keys={} | proxy_hints={}",
                        snap.probe_stage,
                        snap.discovery_epoch,
                        d.path_entries.len(),
                        git_state,
                        d.ssh_pub_keys.len(),
                        d.proxy_hints.len()
                    ));
                    rows.push("Action: Rescan host accounts".to_owned());
                    rows.push(format!(
                        "Detected Accounts (Live Inventory): {}",
                        snap.accounts.len()
                    ));
                    for acct in snap.accounts.iter().take(16) {
                        let usage = if acct.usage_source.is_empty() {
                            "none"
                        } else {
                            acct.usage_source.as_str()
                        };
                        rows.push(format!(
                            "{} | {} | {:?} | {:?} | usage={}",
                            acct.provider, acct.account_fp, acct.observed, acct.verdict, usage
                        ));
                    }
                    if let Some(banner) = self.host_discovery_recovery_banner() {
                        rows.push(banner);
                    }
                }
                if let Some(ref rollup) = self.host_usage_rollup {
                    if !rollup.enabled {
                        rows.push(
                            "Offline Usage Rollups: disabled (run `srx auth usage --enable` or set [host_discovery].allow_session_usage_scan = true)"
                                .to_owned(),
                        );
                    } else {
                        rows.push(format!(
                            "Offline Usage Rollups (Estimated): epoch={} | files={}",
                            rollup.rollup_epoch, rollup.files_tracked
                        ));
                        for p in &rollup.providers {
                            let prov = srx_proto::sanitize_discovery_text(&p.provider, 64);
                            let src = srx_proto::sanitize_discovery_text(&p.source_kind, 64);
                            rows.push(format!(
                                "{prov} ({src}) | reqs={} | total={}/{} | today={}/{} | 7d={}/{} | 30d={}/{}",
                                p.request_count,
                                p.input_tokens,
                                p.output_tokens,
                                p.today_input_tokens,
                                p.today_output_tokens,
                                p.last_7d_input_tokens,
                                p.last_7d_output_tokens,
                                p.last_30d_input_tokens,
                                p.last_30d_output_tokens,
                            ));
                        }
                        if !rollup.models.is_empty() {
                            let shown = rollup.models.len().min(8);
                            rows.push(format!("Top Models (Estimated, {shown}):"));
                            for m in rollup.models.iter().take(8) {
                                let prov = srx_proto::sanitize_discovery_text(&m.provider, 64);
                                let model = srx_proto::sanitize_discovery_text(&m.model, 64);
                                rows.push(format!(
                                    "  {prov}/{model} | reqs={} | in={} out={} | cache={}/{} | reason={}",
                                    m.request_count,
                                    m.input_tokens,
                                    m.output_tokens,
                                    m.cache_read_tokens,
                                    m.cache_write_tokens,
                                    m.reasoning_tokens,
                                ));
                            }
                        }
                    }
                }
                rows.push(format!(
                    "Offline catalog: {} providers (zero plaintext secrets)",
                    CANONICAL_PROVIDERS.len()
                ));
                for (id, cat, caps) in CANONICAL_PROVIDERS.iter().take(12) {
                    rows.push(format!("{id} | {cat} | {caps}"));
                }
                rows.push(format!(
                    "... and {} more providers via `srx models`",
                    CANONICAL_PROVIDERS.len().saturating_sub(12)
                ));
                rows
            }
            OpenCodeSettingsPage::Models => vec![
                format!("Active model: {}", self.selected_model),
                format!("Reasoning effort: {}", s.reasoning_effort.label()),
                format!("Compaction buffer: {}%", s.compaction_buffer_pct),
                format!("Favorites: {}", s.favorite_models.join(", ")),
                format!("Recents: {}", s.recent_models.join(", ")),
            ],
            OpenCodeSettingsPage::Agents => vec![
                "Build: full read/write/edit tools under Cedar policy".to_owned(),
                "Plan: read-only proposal mode (inv-9)".to_owned(),
                "General: balanced multi-step reasoning".to_owned(),
                "Explore: fast read-only search and symbol mapping".to_owned(),
            ],
            OpenCodeSettingsPage::Permissions => {
                let mut rows = vec!["Hierarchy: repo -> user -> org (tighten-only)".to_owned()];
                for rule in &s.permission_rules {
                    rows.push(format!(
                        "{} | {} | {}",
                        rule.effect.to_uppercase(),
                        rule.action,
                        rule.resource
                    ));
                }
                rows
            }
            OpenCodeSettingsPage::Timeline => vec![
                format!("Two-phase revert: {}", s.two_phase_revert),
                format!("Revert staged: {}", self.revert_staged),
                format!("Show thinking blocks: {}", self.show_thinking),
                format!("Show tool metadata: {}", self.show_tool_metadata),
                format!("Diff view mode: {}", s.diff_mode.label()),
            ],
            OpenCodeSettingsPage::Shortcuts => vec![
                format!("Send prompt: {}", s.send_shortcut),
                format!("Keymap mode: {:?}", self.keymap_mode),
                "Command palette: Cmd+K / Ctrl+P".to_owned(),
                "Settings hub: Mod+,".to_owned(),
            ],
            OpenCodeSettingsPage::Servers => {
                let mut rows = vec![format!("Registered machines: {}", self.machines.len())];
                for m in &self.machines {
                    rows.push(format!("{} [{}] {}", m.label, m.transport, m.host));
                }
                if self.machines.is_empty() {
                    rows.push("Local srxd connected via owner-only Unix socket.".to_owned());
                }
                rows
            }
            OpenCodeSettingsPage::Worktrees => vec![
                "Shadow-Git snapshot cap: 2 MiB untracked file limit".to_owned(),
                "Protected paths excluded: /, $HOME, and state dir".to_owned(),
                "Per-worktree Git 3.0 ChangeId provenance active".to_owned(),
            ],
            OpenCodeSettingsPage::Mcp => vec![
                "MCP states: Starting, Idle, Disabled, NeedsAuth, Failed".to_owned(),
                "StreamableHTTP and stdio transports gated by Cedar".to_owned(),
                "WASI 0.3 plugin slots run inside OS confinement".to_owned(),
            ],
            OpenCodeSettingsPage::Notifications => vec![
                format!("Desktop notifications: {}", s.notifications_enabled),
                format!("Voice safety gate: {}", s.voice_safety_gate),
                format!("Voice status: {}", self.voice_status),
                "Mobile push: E2EE ChaCha20-Poly1305 (no Worker lock-in)".to_owned(),
            ],
            OpenCodeSettingsPage::Secrets => vec![
                "Storage: OS keyring only (zero plaintext SQLite secrets)".to_owned(),
                "Tunnel keys: Ed25519 NodeID in keyring (zero CT-log leaks)".to_owned(),
                "Web storage: zero localStorage, IndexedDB, or ServiceWorker".to_owned(),
            ],
            OpenCodeSettingsPage::About => vec![
                "Sharbh pure-Rust ADE — OpenCode full-parity workbench".to_owned(),
                format!("Diagnostics: {}", s.diagnostics_status),
                "Automated test suites: enabled across every crate".to_owned(),
            ],
        }
    }

    /// Returns command-palette entries for OpenCode views, workflows, and all 14 settings pages.
    pub fn palette_actions() -> Vec<(&'static str, &'static str, &'static str)> {
        let mut actions = vec![
            ("OpenCode: Toggle Steer / Queue", "Inbox", "chat"),
            ("OpenCode: Toggle Diff Unified / Split", "Diff", "diff"),
            ("OpenCode: Toggle Thinking Blocks", "Timeline", "eye"),
            ("OpenCode: Cycle Reasoning Effort", "Model", "cpu"),
            ("OpenCode: Stage / Clear Revert", "Revert", "undo"),
            ("OpenCode: Next DX Tip", "DX", "alert"),
        ];
        for page in OpenCodeSettingsPage::ALL {
            let label = match page {
                OpenCodeSettingsPage::General => "OpenCode Settings: General",
                OpenCodeSettingsPage::Appearance => "OpenCode Settings: Appearance",
                OpenCodeSettingsPage::Providers => "OpenCode Settings: Providers",
                OpenCodeSettingsPage::Models => "OpenCode Settings: Models",
                OpenCodeSettingsPage::Agents => "OpenCode Settings: Agents",
                OpenCodeSettingsPage::Permissions => "OpenCode Settings: Permissions",
                OpenCodeSettingsPage::Timeline => "OpenCode Settings: Timeline",
                OpenCodeSettingsPage::Shortcuts => "OpenCode Settings: Shortcuts",
                OpenCodeSettingsPage::Servers => "OpenCode Settings: Servers",
                OpenCodeSettingsPage::Worktrees => "OpenCode Settings: Worktrees",
                OpenCodeSettingsPage::Mcp => "OpenCode Settings: MCP",
                OpenCodeSettingsPage::Notifications => "OpenCode Settings: Notifications",
                OpenCodeSettingsPage::Secrets => "OpenCode Settings: Secrets",
                OpenCodeSettingsPage::About => "OpenCode Settings: About",
            };
            actions.push((label, "Settings", "settings"));
        }
        actions
    }

    /// Filters conversation nodes by `timeline_find` (case-insensitive substring).
    pub fn filtered_nodes(&self) -> Vec<&ChatNodeRecord> {
        let q = self.timeline_find.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.nodes.iter().collect();
        }
        self.nodes
            .iter()
            .filter(|n| n.content.to_ascii_lowercase().contains(&q))
            .collect()
    }

    /// Switches active session, hydrates from the 4-entry LRU when warm, and locks mutations until refresh.
    pub fn begin_session_switch(&mut self, session_id: &str) -> bool {
        self.active_session_id = Some(session_id.to_owned());
        self.active_change_id = None;
        self.mutations_locked_until_refresh = true;
        if let Some(pos) = self
            .lru_sessions
            .iter()
            .position(|entry| entry.session_id == session_id)
            && let Some(entry) = self.lru_sessions.remove(pos)
        {
            self.nodes = entry.nodes.clone();
            self.lru_sessions.push_back(entry);
            return true;
        }
        self.nodes.clear();
        false
    }

    /// Completes an async session refresh if `session_id` is still active, updating the 4-entry LRU and unlocking mutations.
    pub fn complete_session_refresh(
        &mut self,
        session_id: &str,
        fresh_change_id: String,
        nodes: Vec<ChatNodeRecord>,
        review_summary: Option<CachedReviewSummary>,
    ) -> bool {
        if self.active_session_id.as_deref() != Some(session_id) {
            return false;
        }
        self.nodes = nodes.clone();
        self.active_change_id = Some(fresh_change_id.clone());
        self.mutations_locked_until_refresh = false;
        if let Some(pos) = self
            .lru_sessions
            .iter()
            .position(|entry| entry.session_id == session_id)
        {
            self.lru_sessions.remove(pos);
        }
        self.lru_sessions.push_back(CachedSessionSnapshot {
            session_id: session_id.to_owned(),
            change_id: fresh_change_id,
            nodes,
            review_summary,
        });
        while self.lru_sessions.len() > SESSION_DETAIL_LRU_CAPACITY {
            self.lru_sessions.pop_front();
        }
        true
    }

    /// Returns `true` only after refresh completes and any expected `ChangeId` matches the active session.
    pub fn can_mutate_active_session(&self, expected_change_id: Option<&str>) -> bool {
        if self.mutations_locked_until_refresh {
            return false;
        }
        match expected_change_id {
            Some(expected) => self.active_change_id.as_deref() == Some(expected),
            None => true,
        }
    }

    /// Returns the number of snapshots currently resident in the 4-entry LRU.
    pub fn cached_session_count(&self) -> usize {
        self.lru_sessions.len()
    }

    /// Returns the cached review summary for `session_id`, if resident in the 4-entry LRU.
    pub fn cached_review_summary(&self, session_id: &str) -> Option<&CachedReviewSummary> {
        self.lru_sessions
            .iter()
            .find(|entry| entry.session_id == session_id)
            .and_then(|entry| entry.review_summary.as_ref())
    }

    /// Builds a deterministic 8x16 visual pairing QR preview matrix for the GPUI Pairing tab.
    pub fn pairing_qr_rows(uri: &str) -> Vec<String> {
        let digest = Sha256::digest(uri.as_bytes());
        let mut rows = Vec::with_capacity(8);
        for row in 0..8usize {
            let mut line = String::with_capacity(32);
            for col in 0..16usize {
                let bit_idx = row * 16 + col;
                let on = (digest[(bit_idx / 8) % digest.len()] >> (bit_idx % 8)) & 1 == 1;
                line.push_str(if on { "██" } else { "  " });
            }
            rows.push(line);
        }
        rows
    }

    /// Cycles the unified agent profile (`Write -> Ask -> Minimal -> Write`).
    pub fn cycle_agent_profile(
        &mut self,
        kiosk_tv: bool,
    ) -> Result<AgentProfileKind, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.agent_profile = self.agent_profile.cycle();
        Ok(self.agent_profile)
    }

    /// Appends a bounded message to the unified chat transcript.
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

    /// Cycles the composer mode (`Agent -> Plan -> Orchestrator -> Fast -> Agent`).
    pub fn cycle_chat_mode(&mut self) -> ChatMode {
        let next = match self.chat_composer.active_mode {
            ChatMode::Agent => ChatMode::Plan,
            ChatMode::Plan => ChatMode::Orchestrator,
            ChatMode::Orchestrator => ChatMode::Fast,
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

    /// Submits the unified chat composer buffer, handling slash commands.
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
        if trimmed == "/orchestrator"
            || trimmed.starts_with("/orchestrator ")
            || trimmed == "/orchestrate"
            || trimmed.starts_with("/orchestrate ")
        {
            self.chat_composer.active_mode = ChatMode::Orchestrator;
            self.agent_mode = "Orchestrator".to_owned();
            let rest = trimmed
                .strip_prefix("/orchestrator")
                .or_else(|| trimmed.strip_prefix("/orchestrate"))
                .unwrap_or("")
                .trim();
            if !rest.is_empty() {
                self.push_chat(format!("[Orchestrator] {rest}"));
                let _ = self.push_thread_card(
                    ThreadCardKind::Prompt,
                    rest.chars().take(48).collect::<String>(),
                    rest,
                    None,
                    Vec::new(),
                );
            } else {
                self.push_chat("[mode] Switched to Orchestrator mode.");
                let _ = self.push_thread_card(
                    ThreadCardKind::CommandBlock,
                    "Mode: Orchestrator",
                    "Switched to Orchestrator mode.",
                    None,
                    Vec::new(),
                );
            }
            return "Chat mode: Orchestrator.".to_owned();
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

    /// Cycles the active model identifier in the unified composer.
    pub fn cycle_model(&mut self) -> String {
        let pos = MODEL_CYCLE
            .iter()
            .position(|&m| m == self.chat_composer.selected_model)
            .unwrap_or(0);
        let next = MODEL_CYCLE[(pos + 1) % MODEL_CYCLE.len()].to_owned();
        self.selected_model = next.clone();
        self.chat_composer.selected_model = next.clone();
        next
    }

    /// Sanitizes a model identifier (allows internal `/` such as `openai/gpt-5`).
    pub fn sanitize_model_id(raw: &str) -> Option<String> {
        if raw
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 96
            || trimmed.starts_with('-')
            || trimmed.starts_with('/')
            || trimmed.contains("..")
            || trimmed.contains('\\')
            || trimmed.chars().any(char::is_whitespace)
        {
            return None;
        }
        Some(trimmed.to_owned())
    }

    /// Selects a model identifier across both `selected_model` and `chat_composer.selected_model`.
    pub fn select_model(&mut self, model_id: &str) -> Option<String> {
        let clean = Self::sanitize_model_id(model_id)?;
        self.selected_model = clean.clone();
        self.chat_composer.selected_model = clean.clone();
        self.settings.recent_models.retain(|m| m != &clean);
        self.settings.recent_models.insert(0, clean.clone());
        self.settings.recent_models.truncate(8);
        Some(clean)
    }

    /// Toggles favorite status for a model identifier (cap 16).
    pub fn toggle_favorite_model(&mut self, model_id: &str) -> Option<bool> {
        let clean = Self::sanitize_model_id(model_id)?;
        if let Some(pos) = self
            .settings
            .favorite_models
            .iter()
            .position(|m| m == &clean)
        {
            self.settings.favorite_models.remove(pos);
            return Some(false);
        }
        if self.settings.favorite_models.len() < 16 {
            self.settings.favorite_models.push(clean);
            Some(true)
        } else {
            None
        }
    }

    /// Cycles the thinking effort level (`low -> medium -> high -> xhigh`).
    pub fn cycle_thinking_level(&mut self) -> String {
        let pos = THINKING_CYCLE
            .iter()
            .position(|&t| t == self.chat_composer.thinking_level)
            .unwrap_or(0);
        let next = THINKING_CYCLE[(pos + 1) % THINKING_CYCLE.len()].to_owned();
        self.chat_composer.thinking_level = next.clone();
        next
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
            || clean.chars().any(srx_proto::is_invisible_or_control)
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
        let mut cursor = workspace_root.to_path_buf();
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err("Invalid attachment path component.".to_owned());
            };
            cursor.push(seg);
            let meta = std::fs::symlink_metadata(&cursor)
                .map_err(|e| format!("Attachment not accessible: {e}"))?;
            if meta.file_type().is_symlink() {
                return Err("Symlink attachments are blocked.".to_owned());
            }
        }
        let meta = std::fs::symlink_metadata(&cursor)
            .map_err(|e| format!("Attachment metadata failed: {e}"))?;
        if !meta.is_file() {
            return Err("Attachment must be a regular file.".to_owned());
        }
        if meta.len() > MAX_ATTACHMENT_BYTES {
            return Err(format!("Attachment exceeds {MAX_ATTACHMENT_BYTES} bytes."));
        }
        let bytes = srx_sys::read_regular_file_capped(&cursor, MAX_ATTACHMENT_BYTES, "attachment")
            .map_err(|e| format!("Attachment read failed: {e}"))?;
        let digest = sha256_hex_lower(&bytes);
        let mime_type = match cursor.extension().and_then(|s| s.to_str()).unwrap_or("") {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "svg" => "image/svg+xml",
            "md" => "text/markdown",
            "rs" | "txt" | "toml" | "yaml" | "yml" | "json" => "text/plain",
            _ => "application/octet-stream",
        }
        .to_owned();
        let file_name = cursor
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
            self.chat_composer.attachments.push(att.clone());
        }
        Ok(att)
    }

    /// Computes live `/` slash and 5-category `@` mention completions for the chat composer.
    pub fn chat_typeahead(
        &self,
        workspace_files: &[String],
        customizations: &CustomizationListResp,
    ) -> Vec<String> {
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
                let clean: String = val
                    .chars()
                    .filter(|&c| !c.is_control() && !srx_policy::is_invisible_format(c))
                    .collect();
                if !clean.is_empty() && dst.len() < 12 && !dst.contains(&clean) {
                    dst.push(clean);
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
                for entry in customizations
                    .rules
                    .iter()
                    .chain(customizations.skills.iter())
                    .chain(customizations.hooks.iter())
                {
                    if q.is_empty() || entry.name.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@rule:{}", entry.name));
                    }
                }
                return out;
            }
            if let Some(q) = raw_q.strip_prefix("mcp:") {
                for srv in &customizations.mcp_servers {
                    if q.is_empty() || srv.name.to_ascii_lowercase().contains(q) {
                        push_capped(&mut out, format!("@mcp:{}", srv.name));
                    }
                }
                return out;
            }
            for f in workspace_files {
                if out.len() >= 12 {
                    break;
                }
                if (raw_q.is_empty() || f.to_ascii_lowercase().contains(&raw_q))
                    && !srx_policy::is_sensitive_search_path(f)
                {
                    push_capped(&mut out, format!("@{f}"));
                }
            }
            for t in &self.threads {
                if raw_q.is_empty() || t.title.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@conv:{}", t.title));
                }
            }
            for r in &customizations.rules {
                if raw_q.is_empty() || r.name.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@rule:{}", r.name));
                }
            }
            for m in &customizations.mcp_servers {
                if raw_q.is_empty() || m.name.to_ascii_lowercase().contains(&raw_q) {
                    push_capped(&mut out, format!("@mcp:{}", m.name));
                }
            }
            return out;
        }
        Vec::new()
    }

    /// Applies the top live `/` or `@` typeahead candidate into `chat_composer.input`.
    pub fn apply_chat_typeahead_top(
        &mut self,
        workspace_files: &[String],
        customizations: &CustomizationListResp,
    ) -> bool {
        let candidates = self.chat_typeahead(workspace_files, customizations);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_desk_breakpoints_pins_filter_and_qr() {
        let mut desk = OpenCodeDeskState::default();
        desk.update_viewport_width(599);
        assert_eq!(desk.breakpoint, BreakpointClass::Compact);
        desk.update_viewport_width(640);
        assert_eq!(desk.breakpoint, BreakpointClass::NarrowDesktop);
        desk.update_viewport_width(1024);
        assert_eq!(desk.breakpoint, BreakpointClass::Expanded);
        desk.update_viewport_width(1440);
        assert_eq!(desk.breakpoint, BreakpointClass::Expanded);

        assert_eq!(desk.toggle_pin_local("s1"), vec!["s1"]);
        assert_eq!(desk.toggle_pin_local("s2"), vec!["s1", "s2"]);
        assert_eq!(desk.toggle_pin_local("s3"), vec!["s1", "s2", "s3"]);
        assert_eq!(desk.move_pin_up("s3"), vec!["s1", "s3", "s2"]);
        assert_eq!(desk.move_pin_down("s1"), vec!["s3", "s1", "s2"]);
        assert_eq!(desk.reorder_pins(2, 0), vec!["s2", "s3", "s1"]);
        assert_eq!(desk.toggle_pin_local("s3"), vec!["s2", "s1"]);

        let rows = OpenCodeDeskState::pairing_qr_rows("sharbh://pair?code=SRX-123456");
        assert_eq!(rows.len(), 8);
    }

    #[test]
    fn opencode_desk_settings_catalog_slashes_mentions_and_archive() {
        assert_eq!(CANONICAL_PROVIDERS.len(), 42);
        assert_eq!(OPEN_CODE_SLASH_COMMANDS.len(), 16);
        assert_eq!(OpenCodeSettingsPage::ALL.len(), 14);

        let mut desk = OpenCodeDeskState::default();
        let mut slugs = BTreeSet::new();
        for page in OpenCodeSettingsPage::ALL {
            let slug = page.slug();
            assert!(!slug.is_empty(), "empty slug for {page:?}");
            assert!(slugs.insert(slug), "duplicate slug {slug} for {page:?}");
            let rows = desk.settings_detail_rows(page);
            assert!(!rows.is_empty(), "empty rows for {page:?}");
        }
        assert_eq!(slugs.len(), 14);

        let hits = OpenCodeDeskState::filter_slash_commands("/comp");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "/compact");

        let make_snap = |epoch: u64, accounts: Vec<srx_proto::ShadowAccountDto>| {
            srx_proto::HostDiscoveryStatusResp {
                discovery_epoch: epoch,
                probe_stage: srx_proto::ProbeStage::LocalReady,
                debounced: false,
                retry_after_ms: 0,
                defaults: srx_proto::HostDetectedDefaultsDto {
                    path_entries: vec!["/usr/bin".to_owned()],
                    git_user_name: Some("Alice".to_owned()),
                    git_user_email: None,
                    git_signing_key: None,
                    gpg_format: None,
                    ssh_pub_keys: Vec::new(),
                    proxy_hints: Vec::new(),
                },
                accounts,
                diagnostics: srx_proto::HostDiscoveryDiagnostics {
                    discovery_epoch: epoch,
                    ..srx_proto::HostDiscoveryDiagnostics::default()
                },
            }
        };
        assert!(desk.apply_host_discovery(make_snap(2, Vec::new())));
        assert!(!desk.apply_host_discovery(make_snap(1, Vec::new())));
        assert!(desk.host_discovery_recovery_banner().is_some());
        let provider_rows = desk.settings_detail_rows(OpenCodeSettingsPage::Providers);
        assert!(
            provider_rows
                .iter()
                .any(|r| r.contains("Shadow Defaults (HostDetected)"))
        );
        assert!(
            provider_rows
                .iter()
                .any(|r| r.contains("Detected Accounts (Live Inventory): 0"))
        );
        assert!(
            provider_rows
                .iter()
                .any(|r| r.contains("Rescan host accounts"))
        );

        let cli_only = srx_proto::ShadowAccountDto {
            account_fp: "fp-codex".to_owned(),
            provider: "openai".to_owned(),
            handle_label: "cli".to_owned(),
            default_billing_class: "subscription".to_owned(),
            trust_ring_hint: "personal".to_owned(),
            observed: srx_proto::ObservedState::BinaryOnly,
            verdict: srx_proto::PolicyVerdict::NeedsConfirmation,
            source_kind: "cli".to_owned(),
            usage_source: "none".to_owned(),
        };
        assert!(desk.apply_host_discovery(make_snap(3, vec![cli_only])));
        assert!(
            desk.host_discovery_recovery_banner()
                .is_some_and(|b| b.contains("srx wrap"))
        );

        assert!(desk.apply_host_usage_rollup(srx_proto::HostUsageRollupResp::disabled()));
        assert!(
            desk.settings_detail_rows(OpenCodeSettingsPage::Providers)
                .iter()
                .any(|r| r.contains("allow_session_usage_scan = true"))
        );
        let enabled_rollup = srx_proto::HostUsageRollupResp {
            enabled: true,
            rollup_epoch: 4,
            scan_ms: 1,
            files_tracked: 1,
            bytes_read_total: 128,
            symlink_skips: 0,
            truncated_files: 0,
            providers: vec![srx_proto::OfflineProviderRollupDto {
                provider: "openai".to_owned(),
                source_kind: "codex_jsonl".to_owned(),
                accuracy: srx_proto::UsageAccuracy::Estimated,
                files_scanned: 1,
                lines_parsed: 2,
                lines_skipped: 0,
                input_tokens: 90,
                output_tokens: 30,
                cache_read_tokens: 15,
                cache_write_tokens: 0,
                reasoning_tokens: 10,
                request_count: 1,
                today_input_tokens: 90,
                today_output_tokens: 30,
                last_7d_input_tokens: 90,
                last_7d_output_tokens: 30,
                last_30d_input_tokens: 90,
                last_30d_output_tokens: 30,
                last_event_epoch_ms: None,
            }],
            models: vec![srx_proto::OfflineModelUsageDto {
                provider: "moonshot\u{202e}".to_owned(),
                model: "kimi-k2\ninjected".to_owned(),
                input_tokens: 90,
                output_tokens: 30,
                cache_read_tokens: 15,
                cache_write_tokens: 0,
                reasoning_tokens: 10,
                request_count: 1,
                last_event_epoch_ms: None,
            }],
        };
        assert!(desk.apply_host_usage_rollup(enabled_rollup.clone()));
        let mut stale = enabled_rollup;
        stale.rollup_epoch = 3;
        assert!(!desk.apply_host_usage_rollup(stale));
        let prov_rows = desk.settings_detail_rows(OpenCodeSettingsPage::Providers);
        assert!(
            prov_rows
                .iter()
                .any(|r| r.contains("Offline Usage Rollups (Estimated): epoch=4 | files=1"))
        );
        assert!(
            prov_rows
                .iter()
                .any(|r| r.contains("openai (codex_jsonl)") && r.contains("today=90/30"))
        );
        assert!(
            prov_rows
                .iter()
                .any(|r| r.contains("Top Models (Estimated, 1):"))
        );
        assert!(prov_rows.iter().any(|r| {
            r.contains("moonshot/kimi-k2injected") && !r.contains('\n') && !r.contains('\u{202e}')
        }));

        let mentions = OpenCodeDeskState::parse_at_mentions("Check @src/lib.rs, and @README.md.");
        assert_eq!(mentions, vec!["src/lib.rs", "README.md"]);

        assert!(desk.toggle_archive_session("s1"));
        assert!(!desk.toggle_archive_session("s1"));
        assert!(desk.toggle_resolve_comment("c1"));
        assert!(!desk.toggle_resolve_comment("c1"));
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("src/lib.rs"),
            Some("src/lib.rs".to_owned())
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("./README.md"),
            Some("README.md".to_owned())
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("../.env"),
            None
        );
        assert_eq!(OpenCodeDeskState::sanitize_diff_comment_path(""), None);
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("/etc/passwd"),
            None
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("src/a\u{202E}b.rs"),
            None
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("src/a\u{E0041}b.rs"),
            None
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("src\\lib.rs"),
            None
        );

        let mut pin_desk = OpenCodeDeskState::default();
        let oversized_pin = "p".repeat(MAX_PIN_ID_BYTES + 1);
        for bad in [
            "",
            "   ",
            oversized_pin.as_str(),
            "s\u{202E}1",
            "s\u{200B}1",
            "s\u{E0041}1",
        ] {
            assert!(pin_desk.toggle_pin_local(bad).is_empty());
        }
        for i in 0..(MAX_PINNED_SESSIONS + 10) {
            pin_desk.toggle_pin_local(&format!("pin-{i}"));
        }
        assert_eq!(pin_desk.pinned_ids.len(), MAX_PINNED_SESSIONS);

        let oversized_mention = format!("@{}", "m".repeat(MAX_MENTION_BYTES + 1));
        let many_mentions: String = (0..(MAX_AT_MENTIONS + 10))
            .map(|i| format!("@f{i}.rs"))
            .collect::<Vec<_>>()
            .join(" ");
        let parsed = OpenCodeDeskState::parse_at_mentions(&format!(
            "@bad\u{202E}.rs @zw\u{200B}.rs @tag\u{E0041}.rs {oversized_mention} {many_mentions}"
        ));
        assert_eq!(parsed.len(), MAX_AT_MENTIONS);
        assert_eq!(parsed[0], "f0.rs");

        let first_tip = desk.current_dx_tip();
        let next_tip = desk.next_dx_tip();
        assert_ne!(first_tip, next_tip);
        assert_eq!(desk.cycle_compaction_buffer(), 30);
        assert_eq!(desk.cycle_compaction_buffer(), 10);
        assert_eq!(desk.cycle_compaction_buffer(), 15);
        assert_eq!(desk.cycle_compaction_buffer(), 20);
        assert_eq!(desk.toggle_send_shortcut(), "Enter");
        assert_eq!(desk.toggle_send_shortcut(), "Mod+Enter");
        assert!(OpenCodeDeskState::palette_actions().len() >= 20);
    }

    #[test]
    fn opencode_desk_lru_evicts_at_four_and_gates_mutations_on_change_id() {
        let mut desk = OpenCodeDeskState::default();
        let make_node = |id: &str| ChatNodeRecord {
            node_id: id.to_owned(),
            session_id: "s".to_owned(),
            turn_index: 0,
            role: "user".to_owned(),
            content: id.to_owned(),
            model_id: None,
            reasoning: None,
            trust_rank: 1,
            tainted: false,
            payload_cas_hex: String::new(),
            created_ns: 0,
        };

        for idx in 1..=5 {
            let sid = format!("s{idx}");
            assert!(!desk.begin_session_switch(&sid));
            assert!(!desk.can_mutate_active_session(None));
            assert!(desk.complete_session_refresh(
                &sid,
                format!("chg-{idx}"),
                vec![make_node(&format!("n{idx}"))],
                Some(CachedReviewSummary {
                    worktree_id: format!("wt-{idx}"),
                    file_count: idx,
                    added_lines: idx as u32,
                    removed_lines: 0,
                    hunk_count: 1,
                }),
            ));
            assert!(desk.can_mutate_active_session(Some(&format!("chg-{idx}"))));
            assert!(!desk.can_mutate_active_session(Some("chg-stale")));
        }

        // Oldest session (s1) evicted; 4 remain (s2..=s5).
        assert_eq!(desk.cached_session_count(), SESSION_DETAIL_LRU_CAPACITY);
        assert!(desk.cached_review_summary("s1").is_none());
        assert!(desk.cached_review_summary("s2").is_some());

        // Switching to warm s2 hydrates immediately yet locks mutations until fresh refresh.
        assert!(desk.begin_session_switch("s2"));
        assert_eq!(desk.nodes.len(), 1);
        assert_eq!(desk.nodes[0].node_id, "n2");
        assert!(!desk.can_mutate_active_session(Some("chg-2")));

        // Stale refresh for another session is rejected.
        assert!(!desk.complete_session_refresh("s3", "chg-3-new".to_owned(), Vec::new(), None,));
        assert!(!desk.can_mutate_active_session(None));

        assert!(desk.complete_session_refresh(
            "s2",
            "chg-2-fresh".to_owned(),
            vec![make_node("n2-fresh")],
            None,
        ));
        assert!(desk.can_mutate_active_session(Some("chg-2-fresh")));
    }

    #[test]
    fn sanitize_session_title_strips_bidi_rejects_blank_and_caps_120() {
        assert_eq!(
            OpenCodeDeskState::sanitize_session_title("  Refactored\u{202E} Auth\n  "),
            Some("Refactored Auth".to_owned())
        );
        assert_eq!(
            OpenCodeDeskState::sanitize_session_title("   \u{200B}\t "),
            None
        );
        let long = "a".repeat(150);
        assert_eq!(
            OpenCodeDeskState::sanitize_session_title(&long).map(|s| s.chars().count()),
            Some(120)
        );
    }

    #[test]
    fn validate_machine_keychain_and_repo_helpers_fail_closed() {
        assert_eq!(
            OpenCodeDeskState::validate_machine_spec(" buildbox ", "SSH", "buildbox.local"),
            Some((
                "buildbox".to_owned(),
                "ssh".to_owned(),
                "buildbox.local".to_owned()
            ))
        );
        assert_eq!(
            OpenCodeDeskState::validate_machine_spec("relaybox", "relay", "relay.local"),
            Some((
                "relaybox".to_owned(),
                "relay".to_owned(),
                "relay.local".to_owned()
            ))
        );
        assert_eq!(
            OpenCodeDeskState::validate_machine_spec("meshbox", "iroh", "mesh.local"),
            Some((
                "meshbox".to_owned(),
                "iroh".to_owned(),
                "mesh.local".to_owned()
            ))
        );
        assert!(OpenCodeDeskState::validate_machine_spec("box", "telnet", "host").is_none());
        assert!(
            OpenCodeDeskState::validate_machine_spec("box", "ssh", "-oProxyCommand=id").is_none()
        );
        assert!(OpenCodeDeskState::validate_machine_spec("b\u{202E}ox", "ssh", "host").is_none());
        assert_eq!(
            OpenCodeDeskState::validate_keychain_ref("keychain://openai/work"),
            Some("keychain://openai/work".to_owned())
        );
        assert!(OpenCodeDeskState::validate_keychain_ref("sk-live-secret123").is_none());
        assert!(OpenCodeDeskState::validate_keychain_ref("keychain://").is_none());
        assert_eq!(
            OpenCodeDeskState::sanitize_repo_id("repo-next"),
            Some("repo-next".to_owned())
        );
        assert!(OpenCodeDeskState::sanitize_repo_id("../escape").is_none());
        assert!(OpenCodeDeskState::sanitize_repo_id("-flag").is_none());
    }

    #[test]
    fn select_model_and_favorites_sync_and_fail_closed() {
        let mut desk = OpenCodeDeskState::default();
        assert_eq!(
            desk.select_model("openai/gpt-5"),
            Some("openai/gpt-5".to_owned())
        );
        assert_eq!(desk.selected_model, "openai/gpt-5");
        assert_eq!(desk.chat_composer.selected_model, "openai/gpt-5");
        assert_eq!(desk.settings.recent_models[0], "openai/gpt-5");
        assert!(desk.select_model("../bad").is_none());
        assert!(desk.select_model("-flag").is_none());
        assert!(desk.select_model("m\u{202E}odel").is_none());
        assert!(desk.select_model("   ").is_none());
        let added = desk.toggle_favorite_model("openai/gpt-5");
        assert_eq!(added, Some(true));
        let removed = desk.toggle_favorite_model("openai/gpt-5");
        assert_eq!(removed, Some(false));
    }

    #[test]
    fn parse_machine_and_auth_add_drafts_fail_closed() {
        assert_eq!(
            OpenCodeDeskState::parse_machine_add_draft("meshbox iroh mesh.local"),
            Some((
                "meshbox".to_owned(),
                "iroh".to_owned(),
                "mesh.local".to_owned()
            ))
        );
        assert_eq!(
            OpenCodeDeskState::parse_machine_add_draft("relaybox relay relay.local"),
            Some((
                "relaybox".to_owned(),
                "relay".to_owned(),
                "relay.local".to_owned()
            ))
        );
        assert!(
            OpenCodeDeskState::parse_machine_add_draft("bad ssh -oProxyCommand=evil").is_none()
        );
        assert!(OpenCodeDeskState::parse_machine_add_draft("onlytwo ssh").is_none());
        assert_eq!(
            OpenCodeDeskState::parse_auth_add_draft("openai work keychain://openai/work"),
            Some((
                "openai".to_owned(),
                "work".to_owned(),
                "keychain://openai/work".to_owned()
            ))
        );
        assert!(
            OpenCodeDeskState::parse_auth_add_draft("openai bad sk-1234567890abcdefghijklmnop")
                .is_none()
        );
        assert!(OpenCodeDeskState::parse_auth_add_draft("openai empty keychain://").is_none());
        assert!(OpenCodeDeskState::parse_auth_add_draft("openai onlytwo").is_none());
    }

    #[test]
    fn wave31_desk_keychain_diff_path_and_pin_hardening() {
        assert_eq!(
            OpenCodeDeskState::validate_keychain_ref("keychain://sharbh.openai/work"),
            Some("keychain://sharbh.openai/work".to_owned())
        );
        for bad in [
            "keychain://onlyservice",
            "keychain://svc/a/b",
            "keychain://svc/../x",
            "keychain://svc/acct\u{202E}",
        ] {
            assert!(OpenCodeDeskState::validate_keychain_ref(bad).is_none());
        }

        assert!(OpenCodeDeskState::sanitize_diff_comment_path(&"a".repeat(513)).is_none());
        assert!(OpenCodeDeskState::sanitize_diff_comment_path(" src/lib.rs\u{202E} ").is_none());
        assert_eq!(
            OpenCodeDeskState::sanitize_diff_comment_path("./src/lib.rs"),
            Some("src/lib.rs".to_owned())
        );

        let mut desk = OpenCodeDeskState::default();
        assert!(desk.toggle_pin_local("bad id").is_empty());
        assert!(desk.toggle_pin_local(" s1\n").is_empty());
        assert!(desk.toggle_pin_local("s\u{202E}1").is_empty());
        assert_eq!(desk.toggle_pin_local("sess-1"), vec!["sess-1"]);
    }

    #[test]
    fn wave32_desk_rejects_pretrim_control_and_bidi_in_model_repo_and_machine() {
        assert_eq!(
            OpenCodeDeskState::sanitize_model_id(" gpt-5 "),
            Some("gpt-5".to_owned())
        );
        assert!(OpenCodeDeskState::sanitize_model_id("\ngpt-5").is_none());
        assert!(OpenCodeDeskState::sanitize_model_id("gpt-5\t").is_none());
        assert!(OpenCodeDeskState::sanitize_model_id("gpt-5\u{202E}").is_none());

        assert_eq!(
            OpenCodeDeskState::sanitize_repo_id(" repo-1 "),
            Some("repo-1".to_owned())
        );
        assert!(OpenCodeDeskState::sanitize_repo_id("repo-1\r").is_none());
        assert!(OpenCodeDeskState::sanitize_repo_id("\u{202E}repo-1").is_none());

        assert_eq!(
            OpenCodeDeskState::validate_machine_spec(" box ", " ssh ", " dev.local "),
            Some(("box".to_owned(), "ssh".to_owned(), "dev.local".to_owned()))
        );
        assert!(OpenCodeDeskState::validate_machine_spec("box\n", "ssh", "dev.local").is_none());
        assert!(OpenCodeDeskState::validate_machine_spec("box", "ssh\t", "dev.local").is_none());
        assert!(OpenCodeDeskState::validate_machine_spec("box", "ssh", "dev.local\r").is_none());
    }

    #[test]
    fn hardening_attach_workspace_file_rejects_symlink_oversized_and_invisible_path() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-ui-opencode-attach-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&base).is_ok());

        let mut desk = OpenCodeDeskState::default();
        for ch in ['\u{202E}', '\u{FFF9}'] {
            assert!(
                desk.attach_workspace_file(&base, &format!("note{ch}.txt"))
                    .is_err()
            );
        }

        let good = base.join("ok.txt");
        assert!(std::fs::write(&good, b"hello").is_ok());
        let att = desk.attach_workspace_file(&base, "ok.txt");
        assert!(att.is_ok());
        if let Ok(a) = att {
            assert_eq!(a.byte_len, 5);
        }

        let big = base.join("big.bin");
        assert!(std::fs::write(&big, vec![b'x'; MAX_ATTACHMENT_BYTES as usize + 1]).is_ok());
        assert!(desk.attach_workspace_file(&base, "big.bin").is_err());

        #[cfg(unix)]
        {
            let link = base.join("link.txt");
            assert!(std::os::unix::fs::symlink(&good, &link).is_ok());
            assert!(desk.attach_workspace_file(&base, "link.txt").is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
