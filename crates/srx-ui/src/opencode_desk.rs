//! OpenCode Desktop parity state and pure-Rust helpers for `srx-ui`.
//!
//! Zero `libwebkit*`, `libgtk*`, `WebView2`, or `libssl*` linkage.

use sha2::{Digest, Sha256};
use srx_editor::KeymapMode;
use srx_kit::{BreakpointClass, ContextAuditSnapshot, WorkspaceMode};
use srx_proto::{
    ChatInboxItemDto, ChatNodeRecord, ChatSessionRecord, DiffCommentRecord, InboxDeliveryMode,
    MachineRecord,
};
use std::collections::BTreeSet;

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
            Self::About => "Version, test posture, and privacy-safe .runecap offline export.",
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
            diagnostics_status: "ready (.runecap v1 offline export, secret-scrubbed)".to_owned(),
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
    pub last_export_json: Option<String>,
    pub archived_session_ids: BTreeSet<String>,
    pub nodes: Vec<ChatNodeRecord>,
    pub inbox: Vec<ChatInboxItemDto>,
    pub pinned_ids: Vec<String>,
    pub composer_text: String,
    pub delivery_mode: InboxDeliveryMode,
    pub agent_mode: String,
    pub selected_model: String,
    pub btw_question: String,
    pub btw_answer: Option<String>,
    pub timeline_find: String,
    pub diff_comments: Vec<DiffCommentRecord>,
    pub resolved_comment_ids: BTreeSet<String>,
    pub machines: Vec<MachineRecord>,
    pub auth_accounts: Vec<srx_proto::AuthAccountSummaryDto>,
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
}

impl Default for OpenCodeDeskState {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            active_session_id: None,
            session_query: String::new(),
            show_archived: false,
            last_export_json: None,
            archived_session_ids: BTreeSet::new(),
            nodes: Vec::new(),
            inbox: Vec::new(),
            pinned_ids: Vec::new(),
            composer_text: String::new(),
            delivery_mode: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            selected_model: "claude-sonnet-4".to_owned(),
            btw_question: String::new(),
            btw_answer: None,
            timeline_find: String::new(),
            diff_comments: Vec::new(),
            resolved_comment_ids: BTreeSet::new(),
            machines: Vec::new(),
            auth_accounts: Vec::new(),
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
        }
    }
}

impl OpenCodeDeskState {
    /// Updates responsive drawer breakpoint from viewport pixel width (`FF-070`).
    pub fn update_viewport_width(&mut self, width_px: u32) {
        let narrow = self.settings.narrow_breakpoint_px;
        self.breakpoint = if width_px < narrow {
            BreakpointClass::Compact
        } else if width_px < 1200 {
            BreakpointClass::Medium
        } else {
            BreakpointClass::Expanded
        };
    }

    /// Toggles `session_id` in the local pinned list and returns the new ordered IDs.
    pub fn toggle_pin_local(&mut self, session_id: &str) -> Vec<String> {
        const MAX_PINNED_SESSIONS: usize = 128;
        if !is_safe_desk_token(session_id, 128) {
            return self.pinned_ids.clone();
        }
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id) {
            self.pinned_ids.remove(pos);
        } else if self.pinned_ids.len() < MAX_PINNED_SESSIONS {
            self.pinned_ids.push(session_id.to_owned());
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
        const MAX_ARCHIVED_SESSIONS: usize = 2_048;
        if !is_safe_desk_token(session_id, 128) {
            return false;
        }
        if self.archived_session_ids.contains(session_id) {
            self.archived_session_ids.remove(session_id);
            false
        } else if self.archived_session_ids.len() < MAX_ARCHIVED_SESSIONS {
            self.archived_session_ids.insert(session_id.to_owned());
            true
        } else {
            false
        }
    }

    /// Returns sessions matching `session_query`, respecting `show_archived`.
    pub fn filtered_sessions(&self) -> Vec<&ChatSessionRecord> {
        let q = self.session_query.trim().to_ascii_lowercase();
        self.sessions
            .iter()
            .filter(|s| {
                let archived = s.archived || self.archived_session_ids.contains(&s.session_id);
                if q.is_empty() {
                    self.show_archived || !archived
                } else {
                    s.session_id.to_ascii_lowercase().contains(&q)
                        || s.title.to_ascii_lowercase().contains(&q)
                        || s.repo_id.to_ascii_lowercase().contains(&q)
                        || s.agent_mode.to_ascii_lowercase().contains(&q)
                        || s.egress_tier.to_ascii_lowercase().contains(&q)
                }
            })
            .collect()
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
        const MAX_AT_MENTIONS: usize = 64;
        const MAX_MENTION_BYTES: usize = 256;
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for token in text.split_whitespace() {
            if out.len() >= MAX_AT_MENTIONS {
                break;
            }
            if let Some(rest) = token.strip_prefix('@') {
                let cleaned = rest.trim_end_matches([',', '.', ';', ':', ')', ']']);
                if is_safe_desk_token(cleaned, MAX_MENTION_BYTES)
                    && !cleaned.contains("..")
                    && seen.insert(cleaned.to_owned())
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
                let mut rows = vec![format!(
                    "Offline catalog: {} providers (zero plaintext secrets)",
                    CANONICAL_PROVIDERS.len()
                )];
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
}

fn is_safe_desk_token(s: &str, max_bytes: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_bytes
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'..='\u{1160}'
                        | '\u{17B4}'..='\u{17B5}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_desk_breakpoints_pins_filter_and_qr() {
        let mut desk = OpenCodeDeskState::default();
        desk.update_viewport_width(640);
        assert_eq!(desk.breakpoint, BreakpointClass::Compact);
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
        for page in OpenCodeSettingsPage::ALL {
            let rows = desk.settings_detail_rows(page);
            assert!(!rows.is_empty(), "empty rows for {page:?}");
        }

        let hits = OpenCodeDeskState::filter_slash_commands("/comp");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "/compact");

        let mentions = OpenCodeDeskState::parse_at_mentions("Check @src/lib.rs, and @README.md.");
        assert_eq!(mentions, vec!["src/lib.rs", "README.md"]);

        assert!(desk.toggle_archive_session("s1"));
        assert!(!desk.toggle_archive_session("s1"));
        assert!(desk.toggle_resolve_comment("c1"));
        assert!(!desk.toggle_resolve_comment("c1"));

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
    fn parse_at_mentions_and_pins_enforce_bounds_and_reject_traversal_or_tags() {
        let mentions = OpenCodeDeskState::parse_at_mentions(
            "@src/lib.rs @../../etc/passwd @bad\u{E0061}.rs @src/lib.rs",
        );
        assert_eq!(mentions, vec!["src/lib.rs".to_owned()]);

        let flood: String = (0..200)
            .map(|i| format!("@file_{i}.rs"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(OpenCodeDeskState::parse_at_mentions(&flood).len(), 64);

        let mut desk = OpenCodeDeskState::default();
        assert!(desk.toggle_pin_local("bad\u{E0061}").is_empty());
        assert!(!desk.toggle_archive_session("bad\n"));
    }
}
