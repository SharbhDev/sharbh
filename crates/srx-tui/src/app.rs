//! State model for the 5-pane `srx-tui` surface, approval modal, composer, and undo toast.

use crate::report::ReportComposerModal;
use serde::{Deserialize, Serialize};
use srx_icons::theme::{OutputCapability, ResolveInput, ResolvedTheme, ThemeResolver};
use srx_icons::{DefaultIconRegistry, IconMode, IconRegistry, SHARBH_PUA_END, SHARBH_PUA_START};
use srx_kernel::PathRedactionContext;
use srx_kit::ResolvedFontProfile;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{ApprovalCard, ContentDigest, ReportKind};
use std::cell::Cell;
use std::collections::BTreeSet;
use thiserror::Error;

/// Audit summary verifying canonical Sharbh Nerd Font PUA glyphs for `srx-tui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NerdFontGlyphAudit {
    pub total_specs: usize,
    pub unique_pua_count: usize,
    pub pua_start: u32,
    pub pua_end: u32,
    pub issues: Vec<String>,
}

impl NerdFontGlyphAudit {
    /// Returns `true` when all 55 glyphs map uniquely onto `U+E900..=U+E936` with clean fallbacks.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty() && self.total_specs == 55 && self.unique_pua_count == 55
    }
}

/// Audits all canonical Sharbh icon specs for unique `U+E900..=U+E936` PUA mappings and safe fallbacks.
#[must_use]
pub fn verify_nerd_font_glyph_palette() -> NerdFontGlyphAudit {
    let reg = DefaultIconRegistry::new();
    let specs = reg.all_specs();
    let mut seen_pua = BTreeSet::new();
    let mut issues = Vec::new();
    let start = SHARBH_PUA_START;
    let end = SHARBH_PUA_END;

    for spec in specs {
        let mut chars = spec.tui_nerd_font.chars();
        match (chars.next(), chars.next()) {
            (Some(ch), None) => {
                let cp = u32::from(ch);
                if !(start..=end).contains(&cp) {
                    issues.push(format!(
                        "{}: PUA U+{cp:04X} outside U+{start:04X}..=U+{end:04X}",
                        spec.id
                    ));
                } else if !seen_pua.insert(cp) {
                    issues.push(format!("{}: duplicate PUA U+{cp:04X}", spec.id));
                }
            }
            _ => issues.push(format!("{}: tui_nerd_font must be one scalar", spec.id)),
        }
        if spec.tui_unicode.is_empty()
            || spec
                .tui_unicode
                .chars()
                .any(|c| c.is_control() || is_bidi_control(c))
        {
            issues.push(format!("{}: invalid tui_unicode fallback", spec.id));
        }
        if spec.a11y_label.is_empty()
            || spec
                .a11y_label
                .chars()
                .any(|c| c.is_control() || is_bidi_control(c))
        {
            issues.push(format!("{}: invalid a11y_label", spec.id));
        }
        if spec.tui_ascii.is_empty() || !spec.tui_ascii.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            issues.push(format!("{}: invalid tui_ascii fallback", spec.id));
        }
    }

    NerdFontGlyphAudit {
        total_specs: specs.len(),
        unique_pua_count: seen_pua.len(),
        pua_start: start,
        pua_end: end,
        issues,
    }
}

/// Default undo toast lifetime after batch `Reject All` (`U-01`).
pub const DEFAULT_UNDO_TOAST_TTL_MS: u64 = 10_000;

/// Concise ASD-STE100 turn-0 discoverability hint rendered inside resting `Canvas` mode.
pub const CANVAS_TURN0_HINT_TEXT: &str = "Ctrl+P Palette · Alt+S Status · Esc Hide";

/// Maximum additional workspace directories accepted via `/add-dir`.
pub const MAX_TUI_EXTRA_DIRS: usize = 32;

fn validate_extra_dir_arg(raw: &str) -> Result<String, &'static str> {
    use std::path::{Component, Path};
    if raw.is_empty() || raw.len() > 256 {
        return Err("directory path must be 1..=256 bytes");
    }
    if raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("directory path contains forbidden control or invisible characters");
    }
    if raw.split('/').any(|seg| seg == "..")
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("directory path must not contain '..' traversal");
    }
    Ok(raw.to_owned())
}

/// Returns `true` for Unicode Bidirectional isolate/override control characters.
pub use srx_icons::is_bidi_control;

/// Strips ANSI escape sequences (CSI/OSC/DCS/SOS/PM/APC/2-byte ESC), unsafe C0/C1/DEL
/// controls, and Unicode Bidi controls while preserving `\n` and `\t`.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('\x40'..='\x7E').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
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
        if c == '\u{009B}' {
            for next in chars.by_ref() {
                if ('\x40'..='\x7E').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            while let Some(next) = chars.next() {
                if next == '\x07' || next == '\u{009C}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\n' | '\t') {
            out.push(c);
            continue;
        }
        if c < '\u{20}'
            || c == '\u{7F}'
            || ('\u{80}'..='\u{9F}').contains(&c)
            || is_bidi_control(c)
            || srx_policy::is_invisible_format(c)
        {
            continue;
        }
        out.push(c);
    }
    out
}

/// Typed errors emitted by `srx-tui`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TuiError {
    #[error("undo toast not found")]
    ToastNotFound,
    #[error("render failed: {detail}")]
    RenderFailed { detail: String },
    #[error("report rejected: {detail}")]
    ReportRejected { detail: String },
    #[error("invalid theme schema: {detail}")]
    InvalidThemeSchema { detail: String },
    #[error("editor operation failed: {detail}")]
    EditorError { detail: String },
}

/// Terminal layout mode (`Minimal` centered chat default, opt-in 5-pane `Full`, or `--mini`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LayoutMode {
    #[default]
    Minimal,
    Full,
    Mini,
}

/// Resolves terminal density spacing for the active [`LayoutMode`].
///
/// Allows `Normal` in single-column [`LayoutMode::Minimal`] at `>= 80x24` without
/// force-clamping to `Compact`. Delegates to [`srx_kit::effective_tui_density_for_layout`].
#[must_use]
pub fn effective_density_for_tui_layout(
    requested: srx_kit::UiDensity,
    cols: u16,
    rows: u16,
    layout_mode: LayoutMode,
) -> srx_kit::TuiDensitySpacing {
    srx_kit::effective_tui_density_for_layout(
        requested,
        cols,
        rows,
        layout_mode == LayoutMode::Mini,
        layout_mode == LayoutMode::Minimal,
    )
}

/// Formats an inline clamp notice when terminal dimensions clamp the requested density.
#[must_use]
pub fn density_clamp_notice(
    requested: srx_kit::UiDensity,
    spacing: srx_kit::TuiDensitySpacing,
    cols: u16,
    rows: u16,
) -> Option<String> {
    spacing.clamp_reason?;
    Some(format!(
        "Density: {} -> {} ({cols}x{rows})",
        requested.label(),
        spacing.effective.label()
    ))
}

/// Returns the detected newline key hint for the composer footer.
#[must_use]
pub const fn composer_newline_hint(kkp_enabled: bool) -> &'static str {
    if kkp_enabled {
        "Shift+Enter/Ctrl+J: Newline"
    } else {
        "Ctrl+J: Newline"
    }
}

/// Active rendering mode inside `TuiPane::DagPlan` (`FF-129`, toggled with `Ctrl+K p`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PlanViewMode {
    #[default]
    DagTree,
    Kanban,
}

/// Active mnemonic group in the `<leader>` (`Ctrl+K`) HUD (`FF-064`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LeaderGroup {
    #[default]
    Root,
    Help,
    Ui,
    Window,
    Agent,
}

/// Stateful `<leader>` overlay state (`specs/surfaces.md` Section 3.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaderHud {
    pub active: bool,
    pub group: LeaderGroup,
}

/// Outcome returned after executing a slash command or `<leader>` chord.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlashCommandResult {
    /// The command is complete. It printed its own answer or usage text.
    None,
    /// No command of this surface has the given name.
    Unknown,
    OpenedReport(ReportKind),
    ToggledContext,
    ToggledMini(LayoutMode),
    DensityChanged(srx_kit::UiDensity),
    ThemeChanged(String),
    MorphLevelChanged(String),
    SwarmDispatch(srx_kit::SlashDispatchEnvelope),
    EnteredPlanMode,
    EnteredFastMode,
    TriggeredCompaction,
    SideQuestion(String),
    OpenedDiff,
    OpenedAgents,
    OpenedSettings,
    SettingsSetCmd(String),
    AttachCmd(String),
    OpenedPlugins(Option<String>),
    MarketplaceCmd(String),
    AddedDir(String),
    ClearedTranscript,
    RequestedExit,
    ShowHelp,
    ScheduleCmd(String),
    ForkCmd(String),
    LearnCmd(String),
    GrillMeCmd(String),
    TeamworkCmd(String),
    BoostCmd(String),
    AskCmd(String),
    ThinkingCycled(String),
    AuxTabCycled(String),
    BrowserCmd(String),
    MediaPreviewCmd(String),
    DesignCmd(String),
    OpenedIdeWorkbench(IdeOverlayTab),
    OpenedEvalGate,
    OpenedIdentity,
    IdentityCmd(String),
    PtcCmd(String),
    OpenedTool(srx_kit::ToolId),
    ZenModeToggled(bool),
    UsageCmd,
    QuotaCmd,
    AccountsCmd(String),
    BlobsCmd(String),
    ThreadCmd(String),
    ModelCmd(String),
    HandoffCmd(String),
    CheckpointCmd(String),
    CheckpointsCmd,
    QueueCmd,
    RevertCmd(String),
    CommitCmd(String),
    PushCmd(String),
    PrDraftCmd(String),
    ConnectCmd(String),
    ZedCmd(String),
    DeltaCmd(String),
    CollabCmd(String),
    EditorCmd(String),
    RoamCmd(String),
    FrontierCmd(String),
    SpacesCmd(String),
    ViewportCmd(String),
}

/// Six canonical `srx-tui` panes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TuiPane {
    Sessions,
    ChatPty,
    DagPlan,
    DiffReview,
    McpApp,
    Editor,
}

impl TuiPane {
    /// Returns all six panes in canonical cycle order.
    pub const ALL: [Self; 6] = [
        Self::Sessions,
        Self::ChatPty,
        Self::DagPlan,
        Self::DiffReview,
        Self::McpApp,
        Self::Editor,
    ];

    /// Returns the ASD-STE100 pane title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Sessions => "Sessions",
            Self::ChatPty => "Chat/PTY",
            Self::DagPlan => "DAG Plan",
            Self::DiffReview => "Diff Review",
            Self::McpApp => "MCP App",
            Self::Editor => "Editor",
        }
    }

    /// Advances focus to the next pane.
    pub fn next(self) -> Self {
        match self {
            Self::Sessions => Self::ChatPty,
            Self::ChatPty => Self::DagPlan,
            Self::DagPlan => Self::DiffReview,
            Self::DiffReview => Self::McpApp,
            Self::McpApp => Self::Editor,
            Self::Editor => Self::Sessions,
        }
    }

    /// Moves focus to the previous pane.
    pub fn prev(self) -> Self {
        match self {
            Self::Sessions => Self::Editor,
            Self::ChatPty => Self::Sessions,
            Self::DagPlan => Self::ChatPty,
            Self::DiffReview => Self::DagPlan,
            Self::McpApp => Self::DiffReview,
            Self::Editor => Self::McpApp,
        }
    }
}

/// Composer autonomy cycle mode (`Shift+Tab` never enters `DarkFactory`, `V-AGT-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ComposerCycleMode {
    Manual,
    #[default]
    PairXp,
    PlanOnly,
}

impl ComposerCycleMode {
    /// Cycles strictly across `Manual`, `PairXp`, and `PlanOnly`.
    pub fn cycle(self) -> Self {
        match self {
            Self::Manual => Self::PairXp,
            Self::PairXp => Self::PlanOnly,
            Self::PlanOnly => Self::Manual,
        }
    }

    /// Returns the short status badge label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::PairXp => "PairXp",
            Self::PlanOnly => "PlanOnly",
        }
    }
}

/// Submission behavior produced by composer key chords (`Enter = Queue`, `Alt+Enter = Steer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitAction {
    Queue(String),
    Steer(String),
    CancelTurn,
}

/// Stateful composer enforcing safe `Shift+Tab` cycling and double-`Esc` cancel.
#[derive(Clone, Debug, Default)]
pub struct ComposerState {
    pub mode: ComposerCycleMode,
    pub buffer: String,
    pub pending_esc: bool,
    pub last_action: Option<SubmitAction>,
    /// True only after `/` is typed at column 0 of an empty composer (never on paste or Vim Normal).
    pub slash_popup_open: bool,
    /// When true, composer is in Vim Normal mode and suppresses `/` slash popup.
    pub vim_normal_mode: bool,
    /// True after a notice told the user the composer is full, so a held key does not spam it.
    pub limit_notified: bool,
}

impl ComposerState {
    /// Handles `Shift+Tab` without ever entering `DarkFactory`.
    pub fn shift_tab(&mut self) {
        self.mode = self.mode.cycle();
        self.pending_esc = false;
    }

    /// Inserts one typed character, opening `/` popup only at column 0 of an empty non-Vim composer.
    pub fn insert_typed_char(&mut self, c: char) {
        self.pending_esc = false;
        if c == '/' && self.buffer.is_empty() && !self.vim_normal_mode {
            self.slash_popup_open = true;
        }
        self.buffer.push(c);
        if self.slash_popup_open
            && (self.vim_normal_mode
                || !self.buffer.starts_with('/')
                || self.buffer.chars().any(char::is_whitespace))
        {
            self.slash_popup_open = false;
        }
    }

    /// Inserts pasted text without ever opening the `/` slash popup. Returns `false`
    /// and leaves the buffer unchanged when the whole paste would exceed `max_bytes`,
    /// so the caller can warn instead of silently cutting the paste.
    #[must_use]
    pub fn insert_pasted_text(&mut self, text: &str, max_bytes: usize) -> bool {
        self.pending_esc = false;
        self.slash_popup_open = false;
        if self.buffer.len().saturating_add(text.len()) > max_bytes {
            return false;
        }
        self.buffer.push_str(text);
        self.limit_notified = false;
        true
    }

    /// Removes one trailing character and closes the slash popup if buffer empties or leaves `/`.
    pub fn backspace(&mut self) {
        self.pending_esc = false;
        self.limit_notified = false;
        self.buffer.pop();
        if self.buffer.is_empty() || !self.buffer.starts_with('/') {
            self.slash_popup_open = false;
        }
    }

    /// Handles `Enter` (`Queue`).
    pub fn submit_queue(&mut self) -> Option<SubmitAction> {
        self.pending_esc = false;
        self.slash_popup_open = false;
        let text = self.buffer.trim().to_owned();
        if text.is_empty() {
            return None;
        }
        self.buffer.clear();
        self.limit_notified = false;
        let action = SubmitAction::Queue(text);
        self.last_action = Some(action.clone());
        Some(action)
    }

    /// Handles `Alt+Enter` (`Steer`).
    pub fn submit_steer(&mut self) -> Option<SubmitAction> {
        self.pending_esc = false;
        self.slash_popup_open = false;
        let text = self.buffer.trim().to_owned();
        if text.is_empty() {
            return None;
        }
        self.buffer.clear();
        self.limit_notified = false;
        let action = SubmitAction::Steer(text);
        self.last_action = Some(action.clone());
        Some(action)
    }

    /// Handles `Esc`; two consecutive taps emit [`SubmitAction::CancelTurn`].
    pub fn tap_escape(&mut self) -> Option<SubmitAction> {
        if self.slash_popup_open {
            self.slash_popup_open = false;
            return None;
        }
        if self.pending_esc {
            self.pending_esc = false;
            let action = SubmitAction::CancelTurn;
            self.last_action = Some(action.clone());
            Some(action)
        } else {
            self.pending_esc = true;
            None
        }
    }
}

/// Four-choice approval modal decision (`specs/surfaces.md` Section 2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalDecisionOption {
    AllowOnce,
    AllowScopedSession,
    Deny,
    AskQuestion,
}

impl ApprovalDecisionOption {
    /// Canonical ordered options presented in the approval modal.
    pub const ALL: [Self; 4] = [
        Self::AllowOnce,
        Self::AllowScopedSession,
        Self::Deny,
        Self::AskQuestion,
    ];

    /// Returns the ASD-STE100 option label.
    pub fn label(self) -> &'static str {
        match self {
            Self::AllowOnce => "Allow once",
            Self::AllowScopedSession => "Allow for session",
            Self::Deny => "Deny",
            Self::AskQuestion => "Ask question",
        }
    }
}

/// Modal state wrapping an [`ApprovalCard`] with 4 discrete options.
#[derive(Clone, Debug)]
pub struct ApprovalModal {
    pub card: ApprovalCard,
    pub daemon_approval_id: Option<String>,
    pub payload_blake3: Option<[u8; 32]>,
    pub selected_index: usize,
    pub chosen: Option<ApprovalDecisionOption>,
    pub minimized: bool,
    pub esc_hint_visible: bool,
    pub dwell_hint_visible: bool,
    opened_at: std::time::Instant,
}

fn parse_uuid_bytes_or_zero(raw: &str) -> [u8; 16] {
    let hex: Vec<u8> = raw.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return [0u8; 16];
    }
    let hex_val = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let (Some(hi), Some(lo)) = (hex_val(hex[i * 2]), hex_val(hex[i * 2 + 1])) else {
            return [0u8; 16];
        };
        *slot = (hi << 4) | lo;
    }
    out
}

impl ApprovalModal {
    /// Minimum dwell time (ms) before a non-reversible Allow choice can be confirmed.
    pub const NON_REVERSIBLE_DWELL_MS: u64 = 500;

    /// Opens an approval modal with Deny selected by default.
    pub fn new(card: ApprovalCard) -> Self {
        Self {
            card,
            daemon_approval_id: None,
            payload_blake3: None,
            selected_index: 2, // Fail-closed default highlight on Deny.
            chosen: None,
            minimized: false,
            esc_hint_visible: false,
            dwell_hint_visible: false,
            opened_at: std::time::Instant::now(),
        }
    }

    /// Builds a modal bound to a durable daemon [`srx_proto::PendingApprovalRecord`].
    pub fn from_pending_record(rec: &srx_proto::PendingApprovalRecord) -> Self {
        let (action_risk, reversible, arming_deadzone_ms) = match rec
            .action_risk
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "destructive" | "high" | "critical" => (3, false, 500),
            "network" | "network_read" | "external_mutation" | "medium" => (2, true, 0),
            _ => (1, true, 0),
        };
        let tainted = rec.scope.to_ascii_lowercase().contains("tainted")
            || rec.title.to_ascii_lowercase().contains("tainted");
        let card = ApprovalCard {
            request_id: parse_uuid_bytes_or_zero(&rec.id),
            session_id: srx_proto::SessionId(
                rec.session_id
                    .as_deref()
                    .map(parse_uuid_bytes_or_zero)
                    .unwrap_or([0u8; 16]),
            ),
            worktree_label: rec
                .session_id
                .clone()
                .unwrap_or_else(|| "workspace".to_owned()),
            agent_label: "srx-agent".to_owned(),
            action_digest: ContentDigest(rec.payload_blake3.unwrap_or([0u8; 32])),
            challenge_nonce: [0u8; 32],
            card_display_digest: srx_proto::Sha256Digest(rec.payload_blake3.unwrap_or([0u8; 32])),
            determining_policy_ids: Vec::new(),
            scope_summary: rec.scope.clone(),
            command_preview: rec.title.clone(),
            diff_hunks: Vec::new(),
            impacted_file_count: 1,
            impacted_symbol_count: 0,
            top_impacted_paths: Vec::new(),
            action_risk,
            reversible,
            tainted,
            session_scope_eligible: !tainted,
            prompt_options: ApprovalDecisionOption::ALL
                .iter()
                .map(|o| o.label().to_owned())
                .collect(),
            arming_deadzone_ms,
            expires_ns: i64::MAX,
        };
        let mut modal = Self::new(card);
        modal.daemon_approval_id = Some(rec.id.clone());
        modal.payload_blake3 = rec.payload_blake3;
        modal
    }

    /// Returns `true` when the approval drawer is expanded and captures input.
    pub fn is_open(&self) -> bool {
        !self.minimized
    }

    /// Returns the required dwell time in milliseconds before allowing the card.
    pub fn required_dwell_ms(&self) -> u64 {
        if self.card.reversible {
            0
        } else {
            u64::from(self.card.arming_deadzone_ms).max(Self::NON_REVERSIBLE_DWELL_MS)
        }
    }

    /// Returns elapsed milliseconds since the modal was opened or restored.
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.opened_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Toggles minimized state without approving or denying the card (`Alt+A`).
    pub fn toggle_minimize(&mut self) -> bool {
        self.minimized = !self.minimized;
        if self.minimized {
            self.esc_hint_visible = false;
            self.dwell_hint_visible = false;
        } else {
            self.opened_at = std::time::Instant::now();
            self.dwell_hint_visible = false;
        }
        self.minimized
    }

    /// Records a blocked `Esc` attempt and reveals the micro-hint (`VER-SURF-27`).
    pub fn handle_escape_blocked(&mut self) {
        self.esc_hint_visible = true;
    }

    /// Moves selection forward across the four choices.
    pub fn select_next(&mut self) {
        self.dwell_hint_visible = false;
        self.selected_index = (self.selected_index + 1) % ApprovalDecisionOption::ALL.len();
    }

    /// Confirms the highlighted choice (fails closed to `Deny` if out of range).
    pub fn confirm(&mut self) -> ApprovalDecisionOption {
        let decision = ApprovalDecisionOption::ALL
            .get(self.selected_index)
            .copied()
            .unwrap_or(ApprovalDecisionOption::Deny);
        self.chosen = Some(decision);
        decision
    }

    /// Confirms the highlighted choice, enforcing dwell before non-reversible Allow.
    pub fn confirm_with_dwell(&mut self, elapsed_ms: u64) -> Result<ApprovalDecisionOption, u64> {
        let decision = ApprovalDecisionOption::ALL
            .get(self.selected_index)
            .copied()
            .unwrap_or(ApprovalDecisionOption::Deny);
        if matches!(
            decision,
            ApprovalDecisionOption::AllowOnce | ApprovalDecisionOption::AllowScopedSession
        ) {
            let required = self.required_dwell_ms();
            if elapsed_ms < required {
                self.dwell_hint_visible = true;
                return Err(required.saturating_sub(elapsed_ms));
            }
        }
        self.dwell_hint_visible = false;
        self.chosen = Some(decision);
        Ok(decision)
    }
}

/// Diff scope filter for review panes (`U-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DiffScopeMode {
    #[default]
    LastTurnOnly,
    CumulativeUnreviewed,
}

/// Non-destructive undo toast emitted after batch `Reject All` (`U-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoToast {
    pub toast_id: [u8; 16],
    pub ttl_ms: u64,
    pub checkpoint_ref: ContentDigest,
}

/// Review pane controller managing scope and undo recovery (`U-01`).
pub trait DiffReviewController: Send + Sync {
    fn set_scope(&mut self, mode: DiffScopeMode);
    fn reject_all(&mut self) -> Result<UndoToast, TuiError>;
    fn restore_toast(&mut self, toast_id: [u8; 16]) -> Result<(), TuiError>;
}

/// Risk-classified unified diff section inside [`TuiDiffReview`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDiffSection {
    pub path: String,
    pub risk: srx_kit::DiffHunkRisk,
    pub lines: Vec<String>,
}

/// In-memory diff review controller for `srx-tui`.
#[derive(Clone, Debug, Default)]
pub struct TuiDiffReview {
    pub scope: DiffScopeMode,
    pub hunks: Vec<String>,
    pub comments: Vec<srx_proto::DiffCommentRecord>,
    pub show_boilerplate_hunks: bool,
    pub active_toast: Option<UndoToast>,
    saved_hunks: Vec<String>,
    next_toast_seq: u8,
}

impl TuiDiffReview {
    /// Toggles visibility of auto-folded boilerplate diff sections.
    pub fn toggle_boilerplate_hunks(&mut self) -> bool {
        self.show_boilerplate_hunks = !self.show_boilerplate_hunks;
        self.show_boilerplate_hunks
    }

    /// Groups `self.hunks` by file header and stably sorts sections by risk (`High` -> `Normal` -> `Boilerplate`).
    pub fn prioritized_sections(&self) -> Vec<TuiDiffSection> {
        if self.hunks.is_empty() {
            return Vec::new();
        }
        let mut raw_sections: Vec<(String, Vec<String>)> = Vec::new();
        let mut cur_path = "diff".to_owned();
        let mut cur_lines: Vec<String> = Vec::new();

        for line in &self.hunks {
            if let Some(rest) = line.strip_prefix("diff --git ") {
                if !cur_lines.is_empty() {
                    raw_sections.push((
                        std::mem::take(&mut cur_path),
                        std::mem::take(&mut cur_lines),
                    ));
                }
                cur_path = rest
                    .split_once(" b/")
                    .map(|(_, b)| b.trim())
                    .unwrap_or_else(|| rest.trim())
                    .to_owned();
                cur_lines.push(line.clone());
            } else {
                if cur_path == "diff"
                    && let Some(path) = line.strip_prefix("+++ b/")
                {
                    let trimmed = path.trim();
                    if !trimmed.is_empty() {
                        cur_path = trimmed.to_owned();
                    }
                }
                cur_lines.push(line.clone());
            }
        }
        if !cur_lines.is_empty() {
            raw_sections.push((cur_path, cur_lines));
        }

        let mut sections: Vec<TuiDiffSection> = raw_sections
            .into_iter()
            .map(|(path, lines)| {
                let joined = lines.join("\n");
                let risk = srx_kit::classify_hunk_risk(&path, &joined);
                TuiDiffSection { path, risk, lines }
            })
            .collect();
        sections.sort_by_key(|s| s.risk);
        sections
    }
}

impl DiffReviewController for TuiDiffReview {
    fn set_scope(&mut self, mode: DiffScopeMode) {
        self.scope = mode;
    }

    fn reject_all(&mut self) -> Result<UndoToast, TuiError> {
        self.saved_hunks = self.hunks.clone();
        self.hunks.clear();
        self.next_toast_seq = self.next_toast_seq.wrapping_add(1);
        if self.next_toast_seq == 0 {
            self.next_toast_seq = 1;
        }
        let toast = UndoToast {
            toast_id: [self.next_toast_seq; 16],
            ttl_ms: DEFAULT_UNDO_TOAST_TTL_MS,
            checkpoint_ref: ContentDigest([self.next_toast_seq; 32]),
        };
        self.active_toast = Some(toast.clone());
        Ok(toast)
    }

    fn restore_toast(&mut self, toast_id: [u8; 16]) -> Result<(), TuiError> {
        match &self.active_toast {
            Some(t) if t.toast_id == toast_id => {
                self.hunks = self.saved_hunks.clone();
                self.active_toast = None;
                Ok(())
            }
            _ => Err(TuiError::ToastNotFound),
        }
    }
}

/// Segment class audited by `/context` (`U-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextSegmentKind {
    SystemPrompt,
    SkillStub,
    Memory,
    Rules,
    DeferredMcpBlock,
}

/// Exact byte and token count for one `/context` segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextSegment {
    pub kind: ContextSegmentKind,
    pub label: String,
    pub bytes: u64,
    pub tokens: u64,
}

/// Overlay displaying `/context` token totals.
#[derive(Clone, Debug, Default)]
pub struct ContextAuditOverlay {
    pub visible: bool,
    pub segments: Vec<ContextSegment>,
}

impl ContextAuditOverlay {
    /// Returns total tokens across all audited segments.
    pub fn total_tokens(&self) -> u64 {
        self.segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.tokens))
    }
}

/// Host metric series rendered by sparkline widgets (`U-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceMetricKind {
    CpuPct,
    RamBytes,
    GpuLoadPct,
    VramBytes,
    PowerMilliwatts,
    DiskFreeBytes,
}

/// Bounded sparkline data pulled from host diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceSparkline {
    pub kind: ResourceMetricKind,
    pub samples: Vec<u64>,
    pub max_samples: usize,
    pub source: &'static str,
}

/// Live out-of-process worker diagnostics snapshot (`srx-index`, `srx-verify`, `srx-relay`, `srx-mcp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerDiagState {
    pub index_status: Option<srx_proto::IndexStatusResp>,
    pub verify_status: Option<srx_proto::VerifyStatusResp>,
    pub relay_status: Option<srx_proto::RelayStatusResp>,
    pub mcp_status: Option<srx_proto::McpStatusResp>,
    pub mcp_grants: Vec<srx_proto::McpGrantDto>,
    pub last_diagnostic: Option<String>,
}

impl WorkerDiagState {
    /// Returns compact header status chips when at least one worker status is populated.
    pub fn summary_badge(&self) -> Option<String> {
        let mut chips = Vec::new();
        if let Some(idx) = &self.index_status {
            let chip = if idx.worker_found && idx.db_present {
                format!("idx:{}c", idx.chunks)
            } else if idx.worker_found {
                "idx:no-db".to_owned()
            } else {
                "idx:miss".to_owned()
            };
            chips.push(chip);
        }
        if let Some(vst) = &self.verify_status {
            chips.push(if vst.worker_found {
                "vfy:ok".to_owned()
            } else {
                "vfy:miss".to_owned()
            });
        }
        if let Some(rst) = &self.relay_status {
            let chip = if rst.worker_found {
                format!("rly:{:?}", rst.egress_tier)
            } else {
                "rly:miss".to_owned()
            };
            chips.push(chip);
        }
        if let Some(mcp) = &self.mcp_status {
            chips.push(format!("mcp:{}/{}", mcp.healthy_count, mcp.server_count));
        }
        if chips.is_empty() {
            None
        } else {
            Some(chips.join(" "))
        }
    }

    /// Returns a human-readable summary of all workers for `/workers` chat output.
    pub fn summary_line(&self) -> String {
        let idx = match &self.index_status {
            Some(i) => format!(
                "index(found={} db={} chunks={} vecs={} {})",
                i.worker_found, i.db_present, i.chunks, i.vecs, i.status_line
            ),
            None => "index(unavailable)".to_owned(),
        };
        let vst = match &self.verify_status {
            Some(v) => format!(
                "verify(found={} cache_db={} advisory_db={} ver={})",
                v.worker_found,
                v.cache_db_present,
                v.advisory_db_present,
                v.worker_version.as_deref().unwrap_or("none")
            ),
            None => "verify(unavailable)".to_owned(),
        };
        let rst = match &self.relay_status {
            Some(r) => format!(
                "relay(found={} tier={:?} allowed={} paired={} ver={})",
                r.worker_found,
                r.egress_tier,
                r.relay_allowed,
                r.paired_devices,
                r.worker_version.as_deref().unwrap_or("none")
            ),
            None => "relay(unavailable)".to_owned(),
        };
        let mcp = match &self.mcp_status {
            Some(m) => format!(
                "mcp(proto={} healthy={}/{} tools={} grants={})",
                m.protocol_version,
                m.healthy_count,
                m.server_count,
                m.total_tools,
                self.mcp_grants.len()
            ),
            None => "mcp(unavailable)".to_owned(),
        };
        format!("{idx} {vst} {rst} {mcp}")
    }
}

/// Active modal overlay rendered above panes inside `srx-tui`.
/// Active tab inside [`TuiOverlay::IdeWorkbench`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IdeOverlayTab {
    #[default]
    Tasks,
    Problems,
    Settings,
    Keybindings,
    Trust,
    ImportVsCode,
}

/// Active tab inside [`TuiOverlay::Roam`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RoamOverlayTab {
    #[default]
    Places,
    Steps,
    Info,
    Inbox,
    Plugins,
    Docs,
}

impl RoamOverlayTab {
    pub const ALL: [Self; 6] = [
        Self::Places,
        Self::Steps,
        Self::Info,
        Self::Inbox,
        Self::Plugins,
        Self::Docs,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Places => "Places",
            Self::Steps => "Steps",
            Self::Info => "Info",
            Self::Inbox => "Inbox",
            Self::Plugins => "Plugins",
            Self::Docs => "Docs",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Places => Self::Steps,
            Self::Steps => Self::Info,
            Self::Info => Self::Inbox,
            Self::Inbox => Self::Plugins,
            Self::Plugins => Self::Docs,
            Self::Docs => Self::Places,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Places => Self::Docs,
            Self::Steps => Self::Places,
            Self::Info => Self::Steps,
            Self::Inbox => Self::Info,
            Self::Plugins => Self::Inbox,
            Self::Docs => Self::Plugins,
        }
    }

    pub fn from_arg(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "places" | "place" | "things" | "thing" => Some(Self::Places),
            "steps" | "step" => Some(Self::Steps),
            "info" | "session" => Some(Self::Info),
            "inbox" | "requests" => Some(Self::Inbox),
            "plugins" | "plugin" => Some(Self::Plugins),
            "docs" | "doc" => Some(Self::Docs),
            _ => None,
        }
    }
}

/// Interactive client-side Pi Roam state for `srx-tui`.
#[derive(Debug, Clone)]
pub struct TuiRoamState {
    pub workspace: srx_kit::roam::RoamWorkspaceState,
    pub plugins: Vec<srx_proto::RoamPluginRowDto>,
    pub docs: Option<srx_proto::RoamDocsResp>,
    pub selected_place_idx: usize,
    pub selected_inbox_idx: usize,
    pub selected_plugin_idx: usize,
    pub selected_doc_idx: usize,
    pub active_doc_id: Option<String>,
    pub active_doc_outline: bool,
    pub last_notice: Option<String>,
}

impl Default for TuiRoamState {
    fn default() -> Self {
        let global_place = srx_proto::RoamPlaceDto {
            place_id: "global".to_owned(),
            parent_id: None,
            kind: srx_proto::RoamPlaceKind::Global,
            title: "Global".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: true,
            archived: false,
            updated_ns: 0,
        };
        Self {
            workspace: srx_kit::roam::RoamWorkspaceState {
                active_app: "coding".to_owned(),
                active_place_id: "global".to_owned(),
                places: vec![global_place],
                ..srx_kit::roam::RoamWorkspaceState::default()
            },
            plugins: Vec::new(),
            docs: None,
            selected_place_idx: 0,
            selected_inbox_idx: 0,
            selected_plugin_idx: 0,
            selected_doc_idx: 0,
            active_doc_id: None,
            active_doc_outline: false,
            last_notice: None,
        }
    }
}

impl TuiRoamState {
    /// Returns the active Place title (falling back to `active_place_id` or `"Global"`).
    pub fn active_place_title(&self) -> String {
        self.workspace
            .places
            .iter()
            .find(|p| p.place_id == self.workspace.active_place_id)
            .map(|p| p.title.clone())
            .unwrap_or_else(|| {
                if self.workspace.active_place_id.is_empty() {
                    "Global".to_owned()
                } else {
                    self.workspace.active_place_id.clone()
                }
            })
    }

    /// Selects a Place relative to the current index (wrapping around).
    pub fn select_place_by_delta(&mut self, delta: isize) {
        let len = self.workspace.places.len();
        if len == 0 {
            self.selected_place_idx = 0;
            return;
        }
        let next = (self.selected_place_idx as isize + delta).rem_euclid(len as isize) as usize;
        self.selected_place_idx = next;
        self.workspace.active_place_id = self.workspace.places[next].place_id.clone();
    }

    /// Cycles the 6-tab `Session Info` inspector tab by `delta`.
    pub fn cycle_info_tab(&mut self, delta: isize) {
        let tabs = srx_kit::roam::RoamSessionInfoTab::ALL;
        let idx = tabs
            .iter()
            .position(|&t| t == self.workspace.active_info_tab)
            .unwrap_or(0);
        let next = (idx as isize + delta).rem_euclid(tabs.len() as isize) as usize;
        self.workspace.active_info_tab = tabs[next];
    }

    /// Selects an Inbox row relative to the current index (wrapping around).
    pub fn select_inbox_by_delta(&mut self, delta: isize) {
        let len = self.workspace.inbox.len();
        if len == 0 {
            self.selected_inbox_idx = 0;
            return;
        }
        self.selected_inbox_idx =
            (self.selected_inbox_idx as isize + delta).rem_euclid(len as isize) as usize;
    }

    /// Selects a Plugin row relative to the current index (wrapping around).
    pub fn select_plugin_by_delta(&mut self, delta: isize) {
        let len = self.plugins.len();
        if len == 0 {
            self.selected_plugin_idx = 0;
            return;
        }
        self.selected_plugin_idx =
            (self.selected_plugin_idx as isize + delta).rem_euclid(len as isize) as usize;
    }

    /// Selects a Docs index entry relative to the current index (wrapping around).
    pub fn select_doc_by_delta(&mut self, delta: isize) {
        let len = self.docs.as_ref().map_or(0, |d| d.docs.len());
        if len == 0 {
            self.selected_doc_idx = 0;
            return;
        }
        self.selected_doc_idx =
            (self.selected_doc_idx as isize + delta).rem_euclid(len as isize) as usize;
    }

    /// Returns the display label for a `roam_chat_mode_default` setting string.
    pub fn chat_mode_label(settings_mode: &str) -> &'static str {
        match settings_mode.trim().to_ascii_lowercase().as_str() {
            "people" => "People (@srx)",
            "agent" => "Agent",
            _ => "Auto",
        }
    }

    /// Resolves inherited Things for the active Place, filtering config rows unless `show_all_things` is set.
    pub fn effective_things(&self) -> Vec<srx_kit::roam::RoamResolvedThing> {
        let resolved = srx_kit::roam::resolve_inherited_things(
            &self.workspace.places,
            &self.workspace.things,
            &self.workspace.active_place_id,
        );
        if self.workspace.show_all_things {
            resolved
        } else {
            resolved
                .into_iter()
                .filter(|rt| !rt.thing.kind.is_config())
                .collect()
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TuiOverlay {
    #[default]
    None,
    Agents,
    Settings,
    Plugins,
    BtwDrawer,
    AuxPane,
    AskQuestion,
    IdeWorkbench(IdeOverlayTab),
    Roam(RoamOverlayTab),
    EvalGate,
    Identity,
}

/// TUI display view for an active `ui://` MCP App pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAppManifest {
    pub uri: String,
    pub title: String,
    pub tui_fallback: String,
    pub schema_digest: ContentDigest,
}

/// In-flight chat turn that streams tokens from `srxd` state.
pub struct LiveChatWait {
    /// Chat of this turn; empty until `srxd` has created it.
    pub session_id: String,
    /// Repository of this turn, to find the new chat in the list of all chats.
    pub repo_id: Option<String>,
    /// `stream.txt` modified time and length at the wait's start, for new-turn detection.
    pub baseline: Option<(std::time::SystemTime, u64)>,
    /// True once the poll sees this turn's write; while false nothing was shown.
    pub turn_started: bool,
    pub shown: usize,
    pub streamed_text: String,
    /// `events.jsonl` modified time and length at the wait's start, for new-turn detection.
    pub events_baseline: Option<(std::time::SystemTime, u64)>,
    /// True once the poll sees this turn's `events.jsonl` write.
    pub events_started: bool,
    /// Byte offset of consumed complete JSONL lines in `events.jsonl`.
    pub events_shown: usize,
    /// True while the next streamed delta continues the chat entry of the last one.
    pub assistant_line_open: bool,
    /// Prompt text submitted for this turn, kept so a failed daemon restart restores it.
    pub prompt: String,
    /// Workspace root for restarting `srxd` once on disconnect.
    pub workspace_root: Option<std::path::PathBuf>,
    /// True once a disconnect already triggered one `srxd` restart retry.
    pub retried_restart: bool,
    pub rx: std::sync::mpsc::Receiver<Result<srx_proto::ChatPromptResp, String>>,
}

/// Complete state container for the `srx-tui` application.
pub struct TuiApp {
    pub active_pane: TuiPane,
    pub active_tool: srx_kit::ToolId,
    pub layout_mode: LayoutMode,
    pub requested_density: srx_kit::UiDensity,
    pub density_source: srx_kit::DensitySource,
    pub plan_view_mode: PlanViewMode,
    pub leader_hud: LeaderHud,
    pub overlay: TuiOverlay,
    pub picker: Option<crate::opencode::PickerModal>,
    pub active_mode: String,
    pub cli_sandbox_override: bool,
    pub extra_dirs: Vec<String>,
    pub btw_lines: Vec<String>,
    pub subagents: Vec<srx_proto::SubagentDto>,
    pub attachments: Vec<String>,
    pub active_model: String,
    pub thinking_level: String,
    pub aux_tab_index: usize,
    pub zen_mode: bool,
    pub minimal_shell: srx_kit::MinimalShellState,
    pub status_bar_peek_open: bool,
    pub canvas_hint_dismissed: bool,
    pub pending_question: Option<crate::antigravity::PendingQuestionState>,
    pub last_learn_draft: Option<srx_proto::LearnDraftResp>,
    pub sessions: Vec<String>,
    pub active_chat_session_id: Option<String>,
    pub chat_lines: Vec<String>,
    /// Chat pane scroll offset in wrapped rows from the top (used when not following the tail).
    pub chat_scroll_offset: usize,
    /// When true, the chat pane stays pinned to the newest line.
    pub chat_follow_tail: bool,
    /// Visible chat rows from the last render, for scroll bounds.
    pub chat_viewport_rows: Cell<usize>,
    /// Total wrapped chat rows from the last render, for scroll bounds.
    pub chat_total_rows: Cell<usize>,
    /// Inner chat width in cells from the last render, for cap-drop offset math.
    pub chat_inner_width: Cell<usize>,
    pub live_chat: Option<LiveChatWait>,
    pub dag_lines: Vec<String>,
    pub swarm_events: Vec<srx_proto::SwarmPushEvent>,
    pub protocols: srx_proto::ProtocolSurfaceState,
    pub worker_diag: WorkerDiagState,
    pub last_swarm_event_seq: u64,
    pub diff_review: TuiDiffReview,
    pub review_route: crate::review::TuiReviewRouteState,
    pub diff_scroll_offset: usize,
    pub diff_truncated: bool,
    pub mcp_app: Option<McpAppManifest>,
    pub composer: ComposerState,
    pub approval_modal: Option<ApprovalModal>,
    pub report_modal: Option<ReportComposerModal>,
    pub proposal_review: Option<srx_kit::PlanProposalReviewModel>,
    pub context_overlay: ContextAuditOverlay,
    pub sparkline: Option<ResourceSparkline>,
    pub theme: ResolvedTheme,
    pub theme_ref: srx_icons::community::ThemeRef,
    pub theme_polarity: srx_kit::ThemePolarityMode,
    pub os_prefers_dark: bool,
    pub output_cap: OutputCapability,
    pub icon_mode: IconMode,
    pub font_profile: ResolvedFontProfile,
    pub usage: Option<srx_proto::UsageSummaryResp>,
    pub quota_summary: Option<srx_proto::QuotaSummaryResp>,
    pub pool_status: Option<srx_proto::PoolStatusResp>,
    pub host_discovery: Option<srx_proto::HostDiscoveryStatusResp>,
    pub host_usage_rollup: Option<srx_proto::HostUsageRollupResp>,
    pub(crate) last_active_quota_account: Option<(String, String)>,
    pub airgap_view: srx_kit::AirgapSurfaceView,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    pub optical_frontier: Option<srx_kit::OpticalFrontierSurfaceView>,
    pub mesh_banner: srx_kit::MeshBannerState,
    pub identity_view: srx_kit::IdentityStatusView,
    pub identity_detail: srx_kit::IdentityDetailView,
    pub blob_view: srx_kit::BlobSurfaceView,
    pub eval_gate: srx_kit::EvalGateView,
    pub ptc_trace: Option<srx_kit::PtcTraceViewModel>,
    pub threads: Vec<srx_proto::ThreadRecord>,
    pub active_thread_id: Option<String>,
    pub thread_provider_filter: String,
    pub pending_device_approvals: usize,
    pub settings_model: srx_kit::WorkspaceSettingsModel,
    pub morph_slider: srx_kit::MorphSliderState,
    pub surface_config_path: Option<std::path::PathBuf>,
    pub editor: crate::editor::TuiEditorState,
    pub outliner: crate::outliner::TuiOutlinerState,
    pub esc_timeout_ms: u64,
    pub kkp_enabled: bool,
    pub zed_delta: crate::zed::TuiZedDeltaState,
    pub browser_url: String,
    pub browser_frame_epoch: u64,
    pub browser_refs: Vec<BrowserTextRef>,
    /// Untrusted web frames that join the next chat prompt (`Add to Chat`).
    pub browser_context: Vec<String>,
    pub media_preview: Option<MediaPreviewSummary>,
    pub active_spaces: Vec<srx_proto::SpaceSummaryDto>,
    pub active_viewport: Option<srx_proto::ViewportSessionDto>,
    pub active_viewport_tiles: usize,
    pub active_viewport_bytes: u64,
    pub last_live_approval_poll: Option<std::time::Instant>,
    /// Number of chat entries after the one that holds the streamed assistant text.
    pub lines_after_answer: usize,
    pub discovered_skills: Vec<crate::antigravity::DiscoveredSkill>,
    pub discovered_commands: Vec<crate::antigravity::CustomCommandTemplate>,
    pub workspace_files: Vec<String>,
    pub roam: TuiRoamState,
    secrets: LinearSecretMatcher,
}

/// Text-mode `@eN` browser accessibility reference (`FF-097`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserTextRef {
    pub handle: String,
    pub role: String,
    pub accessible_name: String,
}

/// Bounded media metadata summary for `srx-tui` EXIF/Kitty previews.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPreviewSummary {
    pub rel_path: String,
    pub format: String,
    pub dimensions: Option<(u32, u32)>,
    pub byte_len: u64,
    pub exif_note: String,
    pub kitty_supported: bool,
    #[serde(default)]
    pub daemon_png_bytes: Option<u32>,
    #[serde(default)]
    pub daemon_blake3: Option<String>,
}

/// Maximum bytes allowed for `srx-tui` media preview inspection (`10 MiB`).
pub const MAX_TUI_MEDIA_BYTES: u64 = 10 * 1024 * 1024;

/// Detects whether the current terminal advertises Kitty graphics support.
pub fn detect_kitty_graphics_support() -> bool {
    let term = std::env::var("TERM").unwrap_or_default();
    term == "xterm-kitty" || std::env::var_os("KITTY_WINDOW_ID").is_some()
}

/// Inspects a workspace-confined media file header (<= 64 KiB read, <= 10 MiB cap).
pub fn inspect_tui_media_preview(
    workspace_root: &std::path::Path,
    rel_path: &str,
    kitty_supported: bool,
) -> Result<MediaPreviewSummary, String> {
    use std::io::Read;
    let trimmed = rel_path.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        return Err("media path is empty".to_owned());
    }
    let path_obj = std::path::Path::new(trimmed);
    if path_obj.is_absolute()
        || path_obj.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::RootDir
            )
        })
    {
        return Err("media path traversal or absolute path rejected".to_owned());
    }
    if srx_policy::is_sensitive_search_path(trimmed) {
        return Err("sensitive media path rejected".to_owned());
    }
    let norm = trimmed.replace('\\', "/").to_ascii_lowercase();
    for seg in norm.split('/') {
        if matches!(seg, ".env" | ".envrc" | ".ssh" | ".aws" | ".gnupg" | ".git")
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
        {
            return Err("sensitive media path rejected".to_owned());
        }
    }
    let full = workspace_root.join(path_obj);
    let link_meta =
        std::fs::symlink_metadata(&full).map_err(|_| "media file not found".to_owned())?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err("symlink or non-regular media file rejected".to_owned());
    }
    let canon_root = std::fs::canonicalize(workspace_root)
        .map_err(|_| "workspace root unavailable".to_owned())?;
    let canon_file =
        std::fs::canonicalize(&full).map_err(|_| "media file unavailable".to_owned())?;
    if !canon_file.starts_with(&canon_root) {
        return Err("media path escapes workspace root".to_owned());
    }
    let file = srx_sys::open_regular_read_nofollow(&canon_file)
        .map_err(|_| "failed to open media file safely".to_owned())?;
    let byte_len = file
        .metadata()
        .map_err(|_| "media stat failed".to_owned())?
        .len();
    if byte_len > MAX_TUI_MEDIA_BYTES {
        return Err(format!("media file exceeds 10 MiB cap ({byte_len} B)"));
    }
    let mut header = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut header)
        .map_err(|_| "failed to read media header".to_owned())?;
    let (format, dimensions, exif_note) = if header.starts_with(b"\x89PNG\r\n\x1a\n")
        && header.len() >= 24
        && &header[12..16] == b"IHDR"
    {
        let w = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
        let h = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
        ("PNG".to_owned(), Some((w, h)), "none".to_owned())
    } else if header.starts_with(b"\xFF\xD8\xFF") {
        let has_exif = header.windows(6).any(|w| w == b"Exif\0\0");
        let dims = parse_tui_jpeg_dims(&header);
        (
            "JPEG".to_owned(),
            dims,
            if has_exif {
                "EXIF present".to_owned()
            } else {
                "none".to_owned()
            },
        )
    } else if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        ("WebP".to_owned(), None, "none".to_owned())
    } else if (header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a")) && header.len() >= 10
    {
        let w = u16::from_le_bytes([header[6], header[7]]) as u32;
        let h = u16::from_le_bytes([header[8], header[9]]) as u32;
        ("GIF".to_owned(), Some((w, h)), "none".to_owned())
    } else if header.starts_with(b"%PDF-") {
        ("PDF".to_owned(), None, "metadata-only".to_owned())
    } else {
        ("BINARY".to_owned(), None, "unsupported".to_owned())
    };
    Ok(MediaPreviewSummary {
        rel_path: trimmed.replace('\\', "/"),
        format,
        dimensions,
        byte_len,
        exif_note,
        kitty_supported,
        daemon_png_bytes: None,
        daemon_blake3: None,
    })
}

fn parse_tui_jpeg_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 4 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        if matches!(marker, 0xC0 | 0xC2) && seg_len >= 7 {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((w, h));
        }
        i += seg_len;
    }
    None
}

impl Default for TuiApp {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiApp {
    /// Creates a default `srx-tui` state instance with clean sample placeholders.
    pub fn new() -> Self {
        let probed_prefers_dark = srx_kit::detect_terminal_prefers_dark();
        let os_prefers_dark = probed_prefers_dark.unwrap_or(true);
        let theme = ThemeResolver::resolve(ResolveInput {
            auto_hc: true,
            os_prefers_dark: probed_prefers_dark,
            explicit_cvd_safe: Some(false),
            ..ResolveInput::default()
        });
        let theme_ref = srx_icons::community::ThemeRef::Builtin(theme.selection.id);
        let (requested_density, density_source) = resolve_initial_density(
            srx_kit::read_user_global_surface_config().density,
            std::env::var("SRX_DENSITY").ok().as_deref(),
        );
        Self {
            active_pane: TuiPane::ChatPty,
            active_tool: srx_kit::ToolId::Review,
            layout_mode: LayoutMode::Minimal,
            requested_density,
            density_source,
            plan_view_mode: PlanViewMode::DagTree,
            leader_hud: LeaderHud::default(),
            overlay: TuiOverlay::None,
            picker: None,
            active_mode: "Build".to_owned(),
            cli_sandbox_override: false,
            extra_dirs: Vec::new(),
            btw_lines: Vec::new(),
            subagents: Vec::new(),
            attachments: Vec::new(),
            active_model: "local-default".to_owned(),
            thinking_level: "high".to_owned(),
            aux_tab_index: 0,
            zen_mode: false,
            minimal_shell: srx_kit::MinimalShellState::new(),
            status_bar_peek_open: false,
            canvas_hint_dismissed: false,
            pending_question: None,
            last_learn_draft: None,
            sessions: Vec::new(),
            active_chat_session_id: None,
            chat_lines: vec![
                "Sharbh ready (Build). Tab: Build/Plan, / cmd, @ file. Ctrl+Q to quit.".to_owned(),
            ],
            chat_scroll_offset: 0,
            chat_follow_tail: true,
            chat_viewport_rows: Cell::new(0),
            chat_total_rows: Cell::new(0),
            chat_inner_width: Cell::new(1),
            live_chat: None,
            dag_lines: vec!["[done] 0A  [done] 0B  [active] 0C".to_owned()],
            swarm_events: Vec::new(),
            protocols: srx_proto::ProtocolSurfaceState::default(),
            worker_diag: WorkerDiagState::default(),
            last_swarm_event_seq: 0,
            diff_review: TuiDiffReview::default(),
            review_route: crate::review::TuiReviewRouteState::new(false),
            diff_scroll_offset: 0,
            diff_truncated: false,
            mcp_app: None,
            composer: ComposerState::default(),
            approval_modal: None,
            report_modal: None,
            proposal_review: None,
            context_overlay: ContextAuditOverlay::default(),
            sparkline: Some(ResourceSparkline {
                kind: ResourceMetricKind::RamBytes,
                samples: vec![12, 14, 13, 15, 16, 15],
                max_samples: 16,
                source: "srx diag top",
            }),
            theme,
            theme_ref,
            theme_polarity: srx_kit::CANONICAL_SURFACE_DEFAULTS.theme_mode,
            os_prefers_dark,
            output_cap: OutputCapability::TrueColor,
            icon_mode: IconMode::BmpUnicode,
            font_profile: ResolvedFontProfile::default(),
            usage: None,
            quota_summary: None,
            pool_status: None,
            last_active_quota_account: None,
            airgap_view: srx_kit::AirgapSurfaceView::default(),
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            optical_frontier: None,
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            identity_view: srx_kit::IdentityStatusView::inactive(),
            identity_detail: srx_kit::IdentityDetailView::inactive(),
            blob_view: srx_kit::BlobSurfaceView::for_airgap_override(),
            eval_gate: srx_kit::EvalGateView::default(),
            ptc_trace: None,
            threads: Vec::new(),
            active_thread_id: None,
            thread_provider_filter: "all".to_owned(),
            pending_device_approvals: 0,
            settings_model: srx_kit::WorkspaceSettingsModel::default(),
            morph_slider: srx_kit::MorphSliderState {
                active_profile: srx_proto::FidelityProfile::Plain,
                ..srx_kit::MorphSliderState::default()
            },
            surface_config_path: None,
            editor: crate::editor::TuiEditorState::new_scratch(),
            outliner: crate::outliner::TuiOutlinerState::default(),
            esc_timeout_ms: crate::editor::DEFAULT_ESC_TIMEOUT_MS,
            kkp_enabled: false,
            zed_delta: crate::zed::TuiZedDeltaState::default(),
            browser_url: String::new(),
            browser_frame_epoch: 0,
            browser_refs: Vec::new(),
            browser_context: Vec::new(),
            media_preview: None,
            active_spaces: Vec::new(),
            active_viewport: None,
            active_viewport_tiles: 0,
            active_viewport_bytes: 0,
            last_live_approval_poll: None,
            lines_after_answer: 0,
            discovered_skills: Vec::new(),
            discovered_commands: Vec::new(),
            workspace_files: Vec::new(),
            host_discovery: None,
            host_usage_rollup: None,
            roam: TuiRoamState::default(),
            secrets: LinearSecretMatcher::new(),
        }
    }

    /// Returns the agent mode to send with a prompt: the strictest of the session
    /// mode (`active_mode`) and the composer cycle mode. An already read-only
    /// session mode is kept, `PlanOnly` tightens a write mode to read-only, and
    /// `PairXp` never widens a read-only selection, so no combination grants more
    /// rights than either one alone. The value is read when a prompt is sent, so a
    /// running turn keeps its mode and a `Shift+Tab` change takes effect on the next
    /// turn. `Manual` autonomy is not wired yet (issue #2185).
    #[must_use]
    pub fn effective_agent_mode(&self) -> String {
        let active_read_only = matches!(
            self.active_mode.trim().to_ascii_lowercase().as_str(),
            "plan" | "explore"
        );
        if active_read_only {
            self.active_mode.clone()
        } else if self.composer.mode == ComposerCycleMode::PlanOnly {
            "Plan".to_owned()
        } else {
            self.active_mode.clone()
        }
    }

    /// Toggles the active agent mode between `Build` and `Plan`.
    pub fn toggle_agent_mode(&mut self) -> &'static str {
        if self.active_mode.eq_ignore_ascii_case("Build") {
            self.active_mode = "Plan".to_owned();
            "Plan"
        } else {
            self.active_mode = "Build".to_owned();
            "Build"
        }
    }

    /// Applies initial user-global `[surface]` configuration and optional `SRX_RENDER_PROFILE` override.
    pub fn apply_surface_config(
        &mut self,
        cfg: srx_kit::UserSurfaceConfig,
        env_override: Option<&str>,
    ) {
        let env_pref = env_override.and_then(srx_kit::SurfaceProfilePref::parse_loose);
        let used_cfg = env_pref.is_none();
        let effective = env_pref
            .or(cfg.profile)
            .unwrap_or(srx_kit::SurfaceProfilePref::Auto);
        let (auto, default_pct, preferred, active) = match effective {
            srx_kit::SurfaceProfilePref::Auto => {
                (true, 100, None, srx_proto::FidelityProfile::Plain)
            }
            srx_kit::SurfaceProfilePref::Fixed(profile) => {
                (false, profile.default_level_pct(), Some(profile), profile)
            }
        };
        let level_pct = if used_cfg && cfg.profile.is_some() {
            cfg.level_pct.unwrap_or(default_pct).min(100)
        } else {
            default_pct
        };
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct;
        self.morph_slider.preferred_profile = preferred;
        self.morph_slider.active_profile = active;
        if self.density_source != srx_kit::DensitySource::Env
            && self.density_source != srx_kit::DensitySource::Interactive
            && let Some(density) = cfg.density
        {
            self.requested_density = density;
            self.density_source = srx_kit::DensitySource::UserGlobal;
        }
        if let Some(posture) = cfg.chrome_posture {
            self.set_chrome_posture(posture);
        }
    }

    /// Computes active `Zone-0` pin reason flags that pierce `Canvas` unconditionally (`design/minimal.md`).
    #[must_use]
    pub fn active_zone0_pin_reasons(&self) -> u8 {
        let mut bits = 0u8;
        if self.has_pending_approval() || self.pending_device_approvals > 0 {
            bits |= srx_kit::Zone0PinReason::SafetyCapsulePending.bit();
        }
        if self.cli_sandbox_override {
            bits |= srx_kit::Zone0PinReason::BestEffortConfinement.bit();
        }
        if self.airgap_view.egress_tier != srx_proto::EgressTier::AirgapLocal {
            bits |= srx_kit::Zone0PinReason::CloudEgressActive.bit();
        }
        bits
    }

    /// Resolves the effective pure-canvas chrome policy for this TUI viewport.
    #[must_use]
    pub fn resolved_chrome_policy(&self) -> srx_kit::ResolvedChromePolicy {
        srx_kit::resolve_chrome_policy(srx_kit::ChromePolicyInput {
            surface: srx_kit::ChromePolicySurface::Tui,
            requested_posture: Some(self.minimal_shell.posture),
            from_repo_config: false,
            pin_reasons: self.active_zone0_pin_reasons(),
            auto_hc: self.theme_ref.is_high_contrast()
                || self.output_cap == OutputCapability::NoColor,
            reduced_motion: true,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        })
    }

    /// Updates the resting [`srx_kit::ChromePosture`] and clears transient peek state on `Canvas`.
    pub fn set_chrome_posture(&mut self, posture: srx_kit::ChromePosture) {
        self.minimal_shell.set_posture(posture);
        if matches!(posture, srx_kit::ChromePosture::Canvas) {
            self.status_bar_peek_open = false;
        }
    }

    /// Toggles the ephemeral 1-row bottom status/hint bar peek (`Alt+S`).
    pub fn toggle_status_bar_peek(&mut self) {
        self.status_bar_peek_open = !self.status_bar_peek_open;
        self.dismiss_canvas_turn0_hint();
    }

    /// Retires the turn-0 `Canvas` discoverability hint for the remainder of the session.
    pub fn dismiss_canvas_turn0_hint(&mut self) {
        self.canvas_hint_dismissed = true;
    }

    /// Returns `true` when the dismissible turn-0 shortcut hint renders inside resting `Canvas` mode.
    #[must_use]
    pub fn should_show_canvas_turn0_hint(&self) -> bool {
        !self.canvas_hint_dismissed
            && self.layout_mode == LayoutMode::Minimal
            && !self.zen_mode
            && self.active_pane == TuiPane::ChatPty
            && !self.outliner.active
            && !self.status_bar_peek_open
            && !self.leader_hud.active
            && self.picker.is_none()
            && self.report_modal.is_none()
            && !self.has_open_approval()
            && self.overlay == TuiOverlay::None
            && self.live_chat.is_none()
            && self.minimal_shell.posture == srx_kit::ChromePosture::Canvas
            && self.resolved_chrome_policy().mask.hide_status_bar
    }

    /// Sets the requested orthogonal [`srx_kit::UiDensity`] preset.
    pub fn set_density(&mut self, density: srx_kit::UiDensity) {
        self.requested_density = density;
        self.density_source = srx_kit::DensitySource::Interactive;
    }

    /// Cycles [`srx_kit::UiDensity`] (`Compact -> Normal -> Comfortable -> Compact`).
    pub fn cycle_density(&mut self) -> srx_kit::UiDensity {
        let next = self.requested_density.cycle();
        self.set_density(next);
        self.push_chat_line(&format!("[density] set to {}.", next.label()));
        next
    }

    /// Applies `UserGlobal [surface].density` and optional `SRX_DENSITY` override.
    pub fn apply_density_config(
        &mut self,
        user_density: Option<srx_kit::UiDensity>,
        env_density: Option<&str>,
    ) {
        let (density, source) = resolve_initial_density(user_density, env_density);
        self.requested_density = density;
        self.density_source = source;
    }

    /// Sets the TUI Morph Slider stop (`auto`, `f0`..`f5`, or canonical/legacy profile name).
    pub fn set_morph_level(&mut self, raw: &str) -> Result<&'static str, String> {
        let key = raw.trim().to_ascii_lowercase();
        let (auto, level_pct, preferred, active, label) = if key == "auto" {
            (true, 100, None, srx_proto::FidelityProfile::Plain, "auto")
        } else if let Some(profile) = srx_proto::FidelityProfile::parse_str(&key) {
            (
                false,
                profile.default_level_pct(),
                Some(profile),
                profile,
                profile.as_str(),
            )
        } else {
            return Err(format!(
                "unknown morph level '{key}' (expected auto, f0..f5, plain, solid, flat, balanced, layered, optical)"
            ));
        };
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct;
        self.morph_slider.preferred_profile = preferred;
        self.morph_slider.active_profile = active;
        if let Some(path) = self.surface_config_path.as_deref() {
            let pref = if auto {
                srx_kit::SurfaceProfilePref::Auto
            } else {
                preferred.map_or(
                    srx_kit::SurfaceProfilePref::Auto,
                    srx_kit::SurfaceProfilePref::Fixed,
                )
            };
            let _ = srx_kit::write_user_surface_config(
                path,
                srx_kit::UserSurfaceConfig {
                    profile: Some(pref),
                    level_pct: Some(level_pct),
                    backdrop_mode: None,
                    density: None,
                    ..Default::default()
                },
            );
        }
        self.push_chat_line(&format!("[morph] level set to {label}."));
        Ok(label)
    }

    /// Steps the TUI Morph Slider across `[Auto, F0, F1, F2, F3, F4, F5]`.
    pub fn step_morph_slider(&mut self, delta: i8) -> &'static str {
        const STOPS: [&str; 7] = ["auto", "f0", "f1", "f2", "f3", "f4", "f5"];
        let cur: i8 = if self.morph_slider.auto {
            0
        } else {
            match self.morph_slider.preferred_profile {
                Some(p) => (p.to_u8() as i8) + 1,
                None => 0,
            }
        };
        let next = (cur + delta).rem_euclid(STOPS.len() as i8) as usize;
        self.set_morph_level(STOPS[next]).unwrap_or("auto")
    }

    /// Formats the stepped TUI Morph Slider indicator bar.
    pub fn morph_slider_bar(&self) -> String {
        let active_idx = if self.morph_slider.auto {
            0
        } else {
            match self.morph_slider.preferred_profile {
                Some(p) => usize::from(p.to_u8()) + 1,
                None => 0,
            }
        };
        let labels = ["Auto", "F0", "F1", "F2", "F3", "F4", "F5"];
        let parts: Vec<String> = labels
            .iter()
            .enumerate()
            .map(|(i, lbl)| {
                if i == active_idx {
                    format!(">{lbl}<")
                } else {
                    (*lbl).to_owned()
                }
            })
            .collect();
        format!("[{}]", parts.join(" | "))
    }

    /// Updates air-gap egress and radio advisory posture, overriding proximity on `AirgapLocal`.
    pub fn set_airgap_posture(
        &mut self,
        egress_tier: srx_proto::EgressTier,
        radio: srx_proto::HostRadioAdvisory,
    ) {
        self.airgap_view = srx_kit::AirgapSurfaceView::from_posture(egress_tier, radio);
        if egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.proximity_view = srx_kit::ProximitySurfaceView::for_airgap_override();
            self.mesh_banner = srx_kit::MeshBannerState::for_airgap_override();
            self.identity_view = self.identity_view.with_airgap_override();
            self.identity_detail = self.identity_detail.with_airgap_override();
            self.blob_view = srx_kit::BlobSurfaceView::for_airgap_override();
        } else {
            self.blob_view.egress_tier = egress_tier;
        }
        if let Some(ref mut frontier) = self.optical_frontier {
            frontier.airgap_enforced = egress_tier == srx_proto::EgressTier::AirgapLocal;
        }
    }

    /// Stores a validated zero-RF optical `SyncFrontier` sheet synced to current air-gap state.
    pub fn apply_optical_frontier(
        &mut self,
        mut sheet: srx_kit::OpticalFrontierSurfaceView,
    ) -> Result<(), String> {
        sheet.validate()?;
        sheet.airgap_enforced = self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal;
        self.optical_frontier = Some(sheet);
        Ok(())
    }

    /// Clears any retained zero-RF optical `SyncFrontier` sheet.
    pub fn clear_optical_frontier(&mut self) {
        self.optical_frontier = None;
    }

    /// Returns the sanitized one-line summary for the active optical `SyncFrontier` sheet.
    pub fn optical_frontier_summary(&self) -> Option<String> {
        let is_airgap = self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal;
        self.optical_frontier
            .as_ref()
            .filter(|sheet| sheet.validate().is_ok())
            .map(|sheet| {
                let mut effective = sheet.clone();
                effective.airgap_enforced |= is_airgap;
                effective.summary_line()
            })
    }

    /// Updates the displayed Shared Artifacts view while enforcing `AirgapLocal` precedence.
    pub fn set_blob_view(&mut self, mut view: srx_kit::BlobSurfaceView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.blob_view = srx_kit::BlobSurfaceView::for_airgap_override();
        } else {
            view.egress_tier = self.airgap_view.egress_tier;
            self.blob_view = view;
        }
    }

    /// Updates the displayed identity view while enforcing `AirgapLocal` precedence.
    pub fn set_identity_view(&mut self, view: srx_kit::IdentityStatusView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.identity_view = view.with_airgap_override();
        } else {
            self.identity_view = view;
        }
    }

    /// Updates the displayed identity detail view and status badge while enforcing `AirgapLocal`.
    pub fn set_identity_detail(&mut self, detail: srx_kit::IdentityDetailView) {
        let effective = if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            detail.with_airgap_override()
        } else {
            detail
        };
        self.identity_view = effective.status.clone();
        self.identity_detail = effective;
    }

    /// Applies a host discovery snapshot monotonically by `discovery_epoch`.
    pub fn apply_host_discovery_snapshot(
        &mut self,
        resp: srx_proto::HostDiscoveryStatusResp,
    ) -> bool {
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

    /// Formats the two-section host discovery summary (shadow defaults + live accounts) with scrubbing.
    #[must_use]
    pub fn format_host_discovery_summary_lines(&self) -> Vec<String> {
        let Some(ref snap) = self.host_discovery else {
            return vec!["Not yet loaded (run /auth or /config).".to_owned()];
        };
        let mut lines = Vec::new();
        let d = &snap.defaults;
        let git_id = match (d.git_user_name.as_deref(), d.git_user_email.as_deref()) {
            (Some(name), Some(email)) => format!("{name} <{email}>"),
            (Some(name), None) => name.to_owned(),
            (None, Some(email)) => email.to_owned(),
            (None, None) => "none".to_owned(),
        };
        lines.push(format!(
            "Shadow Defaults (HostDetected): stage={:?} epoch={} path_entries={} ssh_keys={} git={} proxies={}",
            snap.probe_stage,
            snap.discovery_epoch,
            d.path_entries.len(),
            d.ssh_pub_keys.len(),
            self.scrub_text(&git_id),
            d.proxy_hints.len()
        ));
        for hint in d.proxy_hints.iter().take(4) {
            let note = if hint.credentials_stripped {
                " (creds stripped)"
            } else {
                ""
            };
            lines.push(format!(
                "  proxy {}: {}{}",
                self.scrub_text(&hint.env_key),
                self.scrub_text(&hint.redacted_url),
                note
            ));
        }
        lines.push(format!(
            "Detected Accounts (Live Inventory): {}",
            snap.accounts.len()
        ));
        let mut has_active = false;
        for acct in snap.accounts.iter().take(16) {
            if matches!(
                acct.observed,
                srx_proto::ObservedState::ActiveLocal | srx_proto::ObservedState::Promoted
            ) && acct.verdict == srx_proto::PolicyVerdict::Allowed
            {
                has_active = true;
            }
            let handle = if acct.handle_label.is_empty() {
                String::new()
            } else {
                format!(" handle={}", self.scrub_text(&acct.handle_label))
            };
            let usage = if acct.usage_source.is_empty() {
                "none"
            } else {
                acct.usage_source.as_str()
            };
            lines.push(format!(
                "  {} | {} | {:?} | {:?} | usage={}{}",
                self.scrub_text(&acct.account_fp),
                self.scrub_text(&acct.provider),
                acct.observed,
                acct.verdict,
                self.scrub_text(usage),
                handle
            ));
        }
        if !has_active {
            lines.push(
                "  Recovery: Run `srx auth activate <fp> --ring <local|org_zdr|personal>` or set an allowlisted API key env var."
                    .to_owned(),
            );
        }
        if let Some(ref rollup) = self.host_usage_rollup {
            if !rollup.enabled {
                lines.push(
                    "Offline Usage Rollups: disabled (run `srx auth usage --enable` or set [host_discovery].allow_session_usage_scan = true)"
                        .to_owned(),
                );
            } else {
                lines.push(format!(
                    "Offline Usage Rollups (Estimated): epoch={} files={}",
                    rollup.rollup_epoch, rollup.files_tracked
                ));
                if rollup.providers.is_empty() {
                    lines.push("  (no local session usage logs found)".to_owned());
                } else {
                    for p in &rollup.providers {
                        lines.push(format!(
                            "  {} ({}) | reqs={} | total_in={} total_out={} | today={}/{} 7d={}/{} 30d={}/{}",
                            self.scrub_text(&p.provider),
                            self.scrub_text(&p.source_kind),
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
                }
                if !rollup.models.is_empty() {
                    let shown = rollup.models.len().min(8);
                    lines.push(format!("  Top Models ({shown}):"));
                    for m in rollup.models.iter().take(8) {
                        lines.push(format!(
                            "    {}/{} | reqs={} | in={} out={} | cache={}/{} reason={}",
                            self.scrub_text(&m.provider),
                            self.scrub_text(&m.model),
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
        lines
    }

    pub(crate) fn sanitize_single_line_badge(raw: &str) -> String {
        srx_kit::sanitize_lane_b_display(raw)
            .chars()
            .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
            .collect()
    }

    /// Updates the displayed proximity view while enforcing `AirgapLocal` precedence.
    pub fn set_proximity_view(&mut self, mut view: srx_kit::ProximitySurfaceView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal || !view.radio_active
        {
            self.proximity_view = srx_kit::ProximitySurfaceView::for_airgap_override();
            return;
        }
        view.badge_label = Self::sanitize_single_line_badge(&view.badge_label);
        view.hostname_exposure_warning =
            Self::sanitize_single_line_badge(&view.hostname_exposure_warning);
        view.controller_power_disclosure =
            Self::sanitize_single_line_badge(&view.controller_power_disclosure);
        view.oversize_fallback_hint =
            Self::sanitize_single_line_badge(&view.oversize_fallback_hint);
        if view
            .pairing_sheet
            .as_ref()
            .is_some_and(|s| s.validate().is_err())
        {
            view.pairing_sheet = None;
        }
        if view.validate().is_err() {
            self.proximity_view = srx_kit::ProximitySurfaceView::disabled();
        } else {
            self.proximity_view = view;
        }
    }

    /// Decodes a 17-byte LE DTN telemetry frame onto `proximity_view`, enforcing `AirgapLocal`.
    pub fn apply_dtn_telemetry_wire(&mut self, raw: &[u8]) -> Result<(), String> {
        let updated = self.proximity_view.clone().with_dtn_telemetry_wire(raw)?;
        self.set_proximity_view(updated);
        Ok(())
    }

    /// Encodes the active DTN telemetry state into 17 LE bytes (`[0; 17]` under `AirgapLocal`).
    pub fn dtn_telemetry_wire(&self) -> Result<[u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES], String> {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            return Ok([0u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES]);
        }
        self.proximity_view.to_dtn_telemetry_wire()
    }

    /// Returns a sanitized single-line disclosure while proximity radio is active outside `AirgapLocal`.
    pub fn proximity_disclosure_line(&self) -> Option<String> {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
            || !self.proximity_view.is_active_posture_valid()
            || !self.proximity_view.is_dtn_consistent()
        {
            return None;
        }
        let warn = Self::sanitize_single_line_badge(&self.proximity_view.hostname_exposure_warning);
        let power =
            Self::sanitize_single_line_badge(&self.proximity_view.controller_power_disclosure);
        let hint = Self::sanitize_single_line_badge(&self.proximity_view.oversize_fallback_hint);
        if warn.trim().is_empty() || power.trim().is_empty() || hint.trim().is_empty() {
            return None;
        }
        let base = format!(
            "{warn} | {power} | TTL: {}s | Fallback: {hint}",
            self.proximity_view.ttl_remaining_secs
        );
        let full = if self.proximity_view.transport_mode.is_some()
            && let Some(summary) = self.proximity_view.dtn_spool_summary()
        {
            format!("{summary} | {base}")
        } else {
            base
        };
        Some(self.scrub_single_line(&full))
    }

    /// Updates the displayed compute-mesh banner while enforcing `AirgapLocal` precedence.
    pub fn set_mesh_banner(&mut self, banner: srx_kit::MeshBannerState) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.mesh_banner = srx_kit::MeshBannerState::for_airgap_override();
        } else {
            self.mesh_banner = banner;
        }
    }

    /// Records one live swarm push event inside a bounded 64-entry ring, deduplicating replays.
    pub fn apply_swarm_push(&mut self, ev: srx_proto::SwarmPushEvent) -> bool {
        const MAX_TUI_SWARM_EVENTS: usize = 64;
        if ev.seq > 0 && ev.seq <= self.last_swarm_event_seq {
            return false;
        }
        self.last_swarm_event_seq = self.last_swarm_event_seq.max(ev.seq);
        let status = self.scrub_single_line(&ev.status);
        let task_key = self.scrub_single_line(&ev.task_key);
        let kind = self.scrub_single_line(&ev.kind);
        let summary = self.scrub_single_line(ev.summary.trim());
        let line = if summary.is_empty() {
            format!("[{status}] {task_key} ({kind})")
        } else {
            format!("[{status}] {task_key} ({kind}) {summary}")
        };
        while self.swarm_events.len() >= MAX_TUI_SWARM_EVENTS {
            self.swarm_events.remove(0);
        }
        self.swarm_events.push(ev);
        while self.dag_lines.len() >= MAX_TUI_SWARM_EVENTS {
            self.dag_lines.remove(0);
        }
        self.dag_lines.push(line);
        true
    }

    /// Replaces resolved theme, terminal output capability, and icon mode.
    pub fn with_theme(
        mut self,
        resolved: ResolvedTheme,
        output_cap: OutputCapability,
        icon_mode: IconMode,
    ) -> Self {
        self.theme_ref = srx_icons::community::ThemeRef::Builtin(resolved.selection.id);
        self.theme = resolved;
        self.output_cap = output_cap;
        self.icon_mode = icon_mode;
        self
    }

    /// Replaces the resolved `VER-SURF-64` sidecar font profile.
    pub fn with_font_profile(mut self, profile: ResolvedFontProfile) -> Self {
        self.font_profile = profile;
        self
    }

    /// Updates the active theme from a built-in, community, or alias slug.
    pub fn set_theme(&mut self, slug: &str, cvd_safe: Option<bool>) {
        let resolved_ref = srx_icons::community::resolve_ref(ResolveInput {
            auto_hc: true,
            cli_theme: Some(slug),
            os_prefers_dark: Some(self.os_prefers_dark),
            explicit_cvd_safe: cvd_safe,
            ..ResolveInput::default()
        });
        self.theme_ref = resolved_ref.theme_ref;
        match resolved_ref.theme_ref {
            srx_icons::community::ThemeRef::Builtin(_) => {
                self.theme = ThemeResolver::resolve(ResolveInput {
                    auto_hc: true,
                    cli_theme: Some(slug),
                    os_prefers_dark: Some(self.os_prefers_dark),
                    explicit_cvd_safe: Some(resolved_ref.cvd_safe),
                    ..ResolveInput::default()
                });
                self.theme.deprecated_alias = resolved_ref.deprecated_alias;
                self.theme.alias_resolved_from = resolved_ref.alias_resolved_from;
                self.theme.fallback_reason = resolved_ref.fallback_reason;
            }
            srx_icons::community::ThemeRef::Community(_) => {
                let fallback_id = if resolved_ref.palette.is_dark() {
                    srx_icons::theme::ThemeId::SharbhDark
                } else {
                    srx_icons::theme::ThemeId::SharbhLight
                };
                self.theme = ThemeResolver::resolve(ResolveInput {
                    auto_hc: true,
                    cli_theme: Some(fallback_id.slug()),
                    os_prefers_dark: Some(self.os_prefers_dark),
                    explicit_cvd_safe: Some(resolved_ref.cvd_safe),
                    ..ResolveInput::default()
                });
                self.theme.deprecated_alias = resolved_ref.deprecated_alias;
                self.theme.alias_resolved_from = resolved_ref.alias_resolved_from;
                self.theme.fallback_reason = resolved_ref.fallback_reason;
            }
        }
    }

    /// Sets [`srx_kit::ThemePolarityMode`] and resolves polarity against `os_prefers_dark` while preserving active community or built-in families.
    pub fn set_theme_polarity(&mut self, mode: srx_kit::ThemePolarityMode) {
        self.theme_polarity = mode;
        let want_dark = !mode.resolve_prefers_light(!self.os_prefers_dark);
        let next_ref = if self.theme_ref.is_dark() != want_dark {
            self.theme_ref.counterpart()
        } else {
            self.theme_ref
        };
        let cvd = self.theme.selection.cvd_safe;
        self.set_theme(next_ref.slug(), Some(cvd));
    }

    /// Cycles [`srx_kit::ThemePolarityMode`] (`System -> Light -> Dark -> System`).
    pub fn cycle_theme_polarity(&mut self) -> srx_kit::ThemePolarityMode {
        let next = self.theme_polarity.cycle();
        self.set_theme_polarity(next);
        self.push_chat_line(&format!("[theme-mode] set to {}.", next.as_str()));
        next
    }

    /// Returns Antigravity pill/chip/button padding metrics for the effective TUI density.
    #[must_use]
    pub fn pill_padding_metrics(&self, cols: u16, rows: u16) -> srx_kit::PillPaddingMetrics {
        let spacing =
            effective_density_for_tui_layout(self.requested_density, cols, rows, self.layout_mode);
        srx_kit::pill_padding_metrics(spacing.effective)
    }

    /// Returns the active unified theme palette (built-in or community).
    #[must_use]
    pub fn active_palette(&self) -> srx_icons::community::ThemePalette {
        srx_icons::community::palette_for(self.theme_ref, self.theme.selection.cvd_safe)
    }

    /// Returns the total rendered diff line count matching `render_diff`.
    #[must_use]
    pub fn diff_total_rows(&self) -> usize {
        let sections = self.diff_review.prioritized_sections();
        if sections.is_empty() {
            return 1;
        }
        let mut count = usize::from(self.diff_truncated);
        for section in &sections {
            let show_header = sections.len() > 1 || section.risk != srx_kit::DiffHunkRisk::Normal;
            if show_header {
                count = count.saturating_add(1);
            }
            if section.risk == srx_kit::DiffHunkRisk::Boilerplate
                && !self.diff_review.show_boilerplate_hunks
            {
                continue;
            }
            count = count.saturating_add(section.lines.len());
        }
        count
    }

    /// Scrolls the diff pane viewport by `delta`, clamping safely within `[0, max_scroll]`.
    pub fn scroll_diff(&mut self, delta: isize, total_rows: usize, viewport_rows: usize) {
        let max_scroll = total_rows.saturating_sub(viewport_rows);
        let base = self.diff_scroll_offset.min(max_scroll);
        let next = if delta >= 0 {
            base.saturating_add(delta.unsigned_abs())
        } else {
            base.saturating_sub(delta.unsigned_abs())
        };
        self.diff_scroll_offset = next.min(max_scroll);
    }

    /// Resets the diff pane scroll offset to the top row.
    pub fn reset_diff_scroll(&mut self) {
        self.diff_scroll_offset = 0;
    }

    /// Records the chat pane metrics from the last render, for scroll bounds.
    pub fn set_chat_metrics(&self, total_rows: usize, viewport_rows: usize, inner_width: usize) {
        self.chat_total_rows.set(total_rows);
        self.chat_viewport_rows.set(viewport_rows);
        self.chat_inner_width.set(inner_width.max(1));
    }

    /// Returns the largest valid chat scroll offset (top row) for the last render.
    fn chat_max_scroll(&self) -> usize {
        self.chat_total_rows
            .get()
            .saturating_sub(self.chat_viewport_rows.get().max(1))
    }

    /// Returns the top row the chat pane renders at, following the tail when enabled.
    #[must_use]
    pub fn chat_scroll_row(&self) -> usize {
        if self.chat_follow_tail {
            self.chat_max_scroll()
        } else {
            self.chat_scroll_offset.min(self.chat_max_scroll())
        }
    }

    /// Reports whether the chat pane is scrolled up, so newer lines sit below the view.
    #[must_use]
    pub fn chat_scrolled_up(&self) -> bool {
        !self.chat_follow_tail && self.chat_scroll_row() < self.chat_max_scroll()
    }

    /// Scrolls the chat pane by whole pages. A negative count scrolls up and stops
    /// following; reaching the bottom follows the tail again (srx-kit scroll semantics).
    pub fn scroll_chat_page(&mut self, pages: isize) {
        let viewport = i64::try_from(self.chat_viewport_rows.get().max(1)).unwrap_or(i64::MAX);
        let max_scroll = self.chat_max_scroll();
        let cur = i64::try_from(self.chat_scroll_row()).unwrap_or(i64::MAX);
        let delta = i64::from(i32::try_from(pages).unwrap_or(0)).saturating_mul(viewport);
        let next = usize::try_from(cur.saturating_add(delta).max(0))
            .unwrap_or(0)
            .min(max_scroll);
        self.chat_scroll_offset = next;
        self.chat_follow_tail = next >= max_scroll;
    }

    /// Snaps the chat pane to the newest line and follows new output.
    pub fn chat_scroll_to_bottom(&mut self) {
        self.chat_follow_tail = true;
        self.chat_scroll_offset = self.chat_max_scroll();
    }

    /// Jumps the chat pane to the oldest line and stops following the tail.
    pub fn chat_scroll_to_top(&mut self) {
        self.chat_follow_tail = false;
        self.chat_scroll_offset = 0;
    }

    /// Returns `true` when an approval modal is currently open and capturing keys.
    pub fn has_open_approval(&self) -> bool {
        self.approval_modal
            .as_ref()
            .is_some_and(ApprovalModal::is_open)
    }

    /// Returns `true` when an approval card is pending (expanded or minimized).
    pub fn has_pending_approval(&self) -> bool {
        self.approval_modal.is_some()
            || self
                .ptc_trace
                .as_ref()
                .is_some_and(srx_kit::PtcTraceViewModel::can_approve)
    }

    /// Applies a [`srx_proto::PtcRunRep`] onto the TUI trace view model and syncs `UndoToast`.
    pub fn apply_ptc_run_rep(&mut self, rep: &srx_proto::PtcRunRep) {
        let vm = srx_kit::PtcTraceViewModel::from_run_rep(rep, srx_proto::SurfaceKind::Tui, false);
        if let Some(kit_toast) = vm.to_undo_toast() {
            self.diff_review.active_toast = Some(UndoToast {
                toast_id: kit_toast.toast_id,
                ttl_ms: kit_toast.ttl_ms,
                checkpoint_ref: kit_toast.checkpoint_ref,
            });
        }
        self.ptc_trace = Some(vm);
    }

    /// Consumes the pending PTC approval banner and builds a `CMD_PTC_RESUME` request.
    pub fn take_ptc_resume_request(
        &mut self,
        session_id: srx_proto::SessionId,
        approved: bool,
    ) -> Option<srx_proto::PtcResumeReq> {
        let req = self
            .ptc_trace
            .as_ref()
            .and_then(|vm| vm.build_resume_request(session_id, approved))?;
        if let Some(vm) = self.ptc_trace.as_mut() {
            vm.approval_banner = None;
        }
        Some(req)
    }

    /// Consumes the active PTC rollback action and `UndoToast`, returning a `CMD_PTC_ROLLBACK` request.
    pub fn take_ptc_rollback_request(&mut self) -> Option<srx_proto::PtcRollbackReq> {
        let req = self
            .ptc_trace
            .as_ref()
            .and_then(srx_kit::PtcTraceViewModel::build_rollback_request)?;
        if let Some(vm) = self.ptc_trace.as_mut() {
            vm.rollback_action = None;
        }
        self.diff_review.active_toast = None;
        Some(req)
    }

    /// Builds a lazy `CMD_PTC_READ_SPAN` request for one spilled step row.
    #[must_use]
    pub fn build_ptc_read_span_request(
        &self,
        session_id: srx_proto::SessionId,
        step_index: u32,
    ) -> Option<srx_proto::PtcReadSpanReq> {
        self.ptc_trace
            .as_ref()
            .and_then(|vm| vm.build_read_span_request(session_id, step_index))
    }

    /// Selects the initial [`LayoutMode`] (`Minimal`, `Full`, or `Mini`).
    pub fn apply_protocol_surface_snapshot(&mut self, state: srx_proto::ProtocolSurfaceState) {
        self.protocols = srx_proto::ProtocolSurfaceState::sanitized_from(state);
    }

    pub fn with_layout_mode(mut self, mode: LayoutMode) -> Self {
        self.layout_mode = mode;
        self
    }

    /// Toggles between [`LayoutMode::Minimal`] (or `Full`) and [`LayoutMode::Mini`].
    pub fn toggle_layout_mode(&mut self) -> LayoutMode {
        self.layout_mode = match self.layout_mode {
            LayoutMode::Minimal | LayoutMode::Full => LayoutMode::Mini,
            LayoutMode::Mini => LayoutMode::Minimal,
        };
        self.layout_mode
    }

    /// Toggles between minimal centered chat and full 5-pane IDE split.
    pub fn toggle_ide_layout(&mut self) -> LayoutMode {
        self.layout_mode = match self.layout_mode {
            LayoutMode::Full => LayoutMode::Minimal,
            LayoutMode::Minimal | LayoutMode::Mini => LayoutMode::Full,
        };
        self.layout_mode
    }

    /// Toggles `TuiPane::DagPlan` between DAG tree and 4-column Kanban (`Ctrl+K p`, `FF-129`).
    pub fn toggle_plan_view_mode(&mut self) -> PlanViewMode {
        self.plan_view_mode = match self.plan_view_mode {
            PlanViewMode::DagTree => PlanViewMode::Kanban,
            PlanViewMode::Kanban => PlanViewMode::DagTree,
        };
        self.plan_view_mode
    }

    /// Opens the `/report` composer modal for `kind`.
    pub fn open_report_composer(&mut self, kind: ReportKind, ctx: PathRedactionContext) {
        self.report_modal = Some(ReportComposerModal::open(kind, ctx));
    }

    /// Closes the `/report` composer modal.
    pub fn close_report_composer(&mut self) {
        self.report_modal = None;
    }

    /// Opens the `<leader>` HUD at the root group.
    pub fn open_leader(&mut self) {
        self.leader_hud = LeaderHud {
            active: true,
            group: LeaderGroup::Root,
        };
    }

    /// Dismisses the `<leader>` HUD and resets to [`LeaderGroup::Root`].
    pub fn cancel_leader(&mut self) {
        self.leader_hud = LeaderHud::default();
    }

    /// Processes one mnemonic keypress while the `<leader>` HUD is active.
    pub fn handle_leader_key(&mut self, ch: char, ctx: PathRedactionContext) -> SlashCommandResult {
        if !self.leader_hud.active {
            return SlashCommandResult::None;
        }
        match (self.leader_hud.group, ch) {
            (LeaderGroup::Root, 'h') => {
                self.leader_hud.group = LeaderGroup::Help;
                SlashCommandResult::None
            }
            (LeaderGroup::Root, 'u') => {
                self.leader_hud.group = LeaderGroup::Ui;
                SlashCommandResult::None
            }
            (LeaderGroup::Root, 'w') => {
                self.leader_hud.group = LeaderGroup::Window;
                SlashCommandResult::None
            }
            (LeaderGroup::Root, 'a') => {
                self.leader_hud.group = LeaderGroup::Agent;
                SlashCommandResult::None
            }
            (LeaderGroup::Root, 'p') => {
                self.cancel_leader();
                let _ = self.toggle_plan_view_mode();
                self.active_pane = TuiPane::DagPlan;
                SlashCommandResult::None
            }
            (LeaderGroup::Help, 'r') => {
                self.cancel_leader();
                self.open_report_composer(ReportKind::Bug, ctx);
                SlashCommandResult::OpenedReport(ReportKind::Bug)
            }
            (LeaderGroup::Window, 'm') => {
                self.cancel_leader();
                let mode = self.toggle_layout_mode();
                SlashCommandResult::ToggledMini(mode)
            }
            (LeaderGroup::Window, 'f') => {
                self.cancel_leader();
                let mode = self.toggle_ide_layout();
                self.push_chat_line(&format!("[layout] {mode:?}"));
                SlashCommandResult::None
            }
            (LeaderGroup::Ui, 't') => {
                self.cancel_leader();
                let next_slug = self.theme.selection.id.counterpart().slug();
                self.set_theme(next_slug, None);
                SlashCommandResult::ThemeChanged(next_slug.to_owned())
            }
            (LeaderGroup::Ui, 'd') => {
                self.cancel_leader();
                let next = self.cycle_density();
                SlashCommandResult::DensityChanged(next)
            }
            (LeaderGroup::Agent, 'a') => {
                self.cancel_leader();
                self.active_pane = TuiPane::Sessions;
                SlashCommandResult::None
            }
            _ => {
                self.cancel_leader();
                SlashCommandResult::None
            }
        }
    }

    /// Opens an interactive `PlanProposalBatch` diff review in `srx-tui`.
    pub fn open_proposal_review(
        &mut self,
        batch: srx_proto::PlanProposalBatch,
        expanded_alias: Option<(String, String)>,
    ) {
        self.proposal_review = Some(srx_kit::PlanProposalReviewModel::new(batch, expanded_alias));
    }

    /// Discards any active `PlanProposalBatch` diff review.
    pub fn discard_proposal_review(&mut self) {
        self.proposal_review = None;
    }

    /// Dispatches TUI slash commands including optional `UserGlobalSwarmConfig` alias expansion.
    pub fn handle_slash_command_with_config(
        &mut self,
        input: &str,
        ctx: PathRedactionContext,
        swarm_cfg: Option<&srx_kernel::UserGlobalSwarmConfig>,
        org_mdm_locks_aliases: bool,
    ) -> SlashCommandResult {
        let mut expanded_alias = None;
        let effective = if let Some(cfg) = swarm_cfg {
            match srx_kernel::expand_user_alias(input, cfg, org_mdm_locks_aliases) {
                Ok(Some((alias, exp))) => {
                    expanded_alias = Some((alias, exp.clone()));
                    exp
                }
                Ok(None) | Err(_) => input.trim().to_owned(),
            }
        } else {
            input.trim().to_owned()
        };
        if let Ok(Some(env)) = srx_kit::parse_swarm_slash_command(&effective, expanded_alias) {
            return SlashCommandResult::SwarmDispatch(env);
        }
        self.handle_slash_command(&effective, ctx)
    }

    /// Dispatches TUI slash commands (`/report`, `/bug`, `/feature`, `/mini`, `/context`, `/theme`, `/hyperplan`, `/brainstorm`, `/map`, `/scout`).
    pub fn handle_slash_command(
        &mut self,
        input: &str,
        ctx: PathRedactionContext,
    ) -> SlashCommandResult {
        let trimmed = input.trim();
        let swarm_error = match srx_kit::parse_swarm_slash_command(trimmed, None) {
            Ok(Some(env)) => return SlashCommandResult::SwarmDispatch(env),
            Ok(None) => String::new(),
            Err(srx_kit::SurfaceError::Platform(msg)) => msg,
            Err(err) => err.to_string(),
        };
        let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((c, r)) => (c, r.trim()),
            None => (trimmed, ""),
        };
        match cmd {
            "/report" | "/bug" => {
                let mut modal = ReportComposerModal::open(ReportKind::Bug, ctx);
                if !rest.is_empty() {
                    modal.set_title(rest);
                }
                self.report_modal = Some(modal);
                SlashCommandResult::OpenedReport(ReportKind::Bug)
            }
            "/feature" => {
                let mut modal = ReportComposerModal::open(ReportKind::Feature, ctx);
                if !rest.is_empty() {
                    modal.set_title(rest);
                }
                self.report_modal = Some(modal);
                SlashCommandResult::OpenedReport(ReportKind::Feature)
            }
            "/mini" => {
                let mode = self.toggle_layout_mode();
                SlashCommandResult::ToggledMini(mode)
            }
            "/context" => {
                self.context_overlay.visible = !self.context_overlay.visible;
                SlashCommandResult::ToggledContext
            }
            "/density" => {
                if rest.is_empty() {
                    self.push_chat_line(&format!(
                        "[density] requested={} source={} (usage: /density compact|normal|comfortable)",
                        self.requested_density.label(),
                        self.density_source.as_str()
                    ));
                    SlashCommandResult::None
                } else if let Some(density) = srx_kit::UiDensity::parse_str(rest) {
                    self.set_density(density);
                    self.push_chat_line(&format!("[density] set to {}.", density.label()));
                    SlashCommandResult::DensityChanged(density)
                } else {
                    self.push_chat_line(&format!(
                        "[density] unknown density '{}' (expected compact, normal, comfortable)",
                        self.scrub_single_line(rest)
                    ));
                    SlashCommandResult::None
                }
            }
            "/theme" if rest.is_empty() => {
                let active = self.theme_ref.slug();
                self.push_chat_line(&format!(
                    "[theme] active={active} (usage: /theme <name>, /themes shows the names)"
                ));
                SlashCommandResult::None
            }
            "/theme" => {
                let before = (self.theme_ref, self.theme);
                self.set_theme(rest, None);
                if self.theme.fallback_reason.is_some() {
                    (self.theme_ref, self.theme) = before;
                    self.push_chat_line(&format!(
                        "[theme] unknown theme '{}' (/themes shows the names)",
                        self.scrub_single_line(rest)
                    ));
                    return SlashCommandResult::None;
                }
                let active_slug = self.theme_ref.slug().to_owned();
                SlashCommandResult::ThemeChanged(active_slug)
            }
            "/morph" => {
                if rest.is_empty() {
                    let bar = self.morph_slider_bar();
                    self.push_chat_line(&format!(
                        "[morph] {bar} (usage: /morph auto|f0|f1|f2|f3|f4)"
                    ));
                    SlashCommandResult::None
                } else {
                    match self.set_morph_level(rest) {
                        Ok(canon) => SlashCommandResult::MorphLevelChanged(canon.to_owned()),
                        Err(msg) => {
                            self.push_chat_line(&format!("[morph] {msg}"));
                            SlashCommandResult::None
                        }
                    }
                }
            }
            "/plan" => {
                self.active_mode = "Plan".to_owned();
                self.push_chat_line("[mode] Two-model Plan mode active.");
                SlashCommandResult::EnteredPlanMode
            }
            "/fast" => {
                self.active_mode = "Fast".to_owned();
                self.push_chat_line("[mode] Fast direct execution mode active.");
                SlashCommandResult::EnteredFastMode
            }
            "/compact" => {
                self.push_chat_line("[context] Compaction requested.");
                SlashCommandResult::TriggeredCompaction
            }
            "/btw" => {
                let clean = self.scrub_single_line(&format!("[btw read-only] {rest}"));
                self.btw_lines.push(clean);
                if self.btw_lines.len() > 64 {
                    let drop_n = self.btw_lines.len() - 64;
                    self.btw_lines.drain(0..drop_n);
                }
                self.overlay = TuiOverlay::BtwDrawer;
                SlashCommandResult::SideQuestion(rest.to_owned())
            }
            "/diff" => {
                self.overlay = TuiOverlay::None;
                self.active_pane = TuiPane::DiffReview;
                SlashCommandResult::OpenedDiff
            }
            "/agents" => {
                self.overlay = TuiOverlay::Agents;
                SlashCommandResult::OpenedAgents
            }
            "/config" | "/settings" => {
                if let Some(sub) = rest.strip_prefix("set ") {
                    SlashCommandResult::SettingsSetCmd(sub.trim().to_owned())
                } else {
                    self.overlay = TuiOverlay::Settings;
                    SlashCommandResult::OpenedSettings
                }
            }
            "/attach" => SlashCommandResult::AttachCmd(rest.to_owned()),
            "/plugin" => {
                let q = (!rest.is_empty()).then(|| rest.to_owned());
                self.overlay = TuiOverlay::Plugins;
                SlashCommandResult::OpenedPlugins(q)
            }
            "/marketplace" => SlashCommandResult::MarketplaceCmd(rest.to_owned()),
            "/add-dir" if rest.is_empty() => {
                self.push_chat_line("[workspace] usage: /add-dir <folder in the workspace>");
                SlashCommandResult::None
            }
            "/add-dir" => {
                let clean = match validate_extra_dir_arg(rest) {
                    Ok(dir) => dir,
                    Err(msg) => {
                        self.push_chat_line(&format!("[workspace] Rejected directory: {msg}"));
                        return SlashCommandResult::None;
                    }
                };
                if !self.extra_dirs.iter().any(|d| d == &clean) {
                    if self.extra_dirs.len() >= MAX_TUI_EXTRA_DIRS {
                        self.push_chat_line(&format!(
                            "[workspace] Directory limit reached ({MAX_TUI_EXTRA_DIRS})."
                        ));
                        return SlashCommandResult::None;
                    }
                    self.extra_dirs.push(clean.clone());
                }
                self.push_chat_line(&format!("[workspace] Added directory: {clean}"));
                SlashCommandResult::AddedDir(clean)
            }
            "/schedule" => SlashCommandResult::ScheduleCmd(rest.to_owned()),
            "/fork" => SlashCommandResult::ForkCmd(rest.to_owned()),
            "/ptc" => SlashCommandResult::PtcCmd(rest.to_owned()),
            "/learn" => SlashCommandResult::LearnCmd(rest.to_owned()),
            "/grill-me" => SlashCommandResult::GrillMeCmd(rest.to_owned()),
            "/teamwork" => {
                self.active_mode = "Teamwork".to_owned();
                self.push_chat_line(&format!("[teamwork] {rest}"));
                SlashCommandResult::TeamworkCmd(rest.to_owned())
            }
            "/boost" => {
                self.active_mode = "Boost".to_owned();
                self.push_chat_line(&format!("[boost] {rest}"));
                SlashCommandResult::BoostCmd(rest.to_owned())
            }
            "/ask" => {
                self.push_chat_line(&format!("[ask] {rest}"));
                SlashCommandResult::AskCmd(rest.to_owned())
            }
            "/thinking" => {
                let idx = crate::antigravity::TUI_THINKING_LEVELS
                    .iter()
                    .position(|t| *t == self.thinking_level)
                    .unwrap_or(0);
                let next = crate::antigravity::TUI_THINKING_LEVELS
                    [(idx + 1) % crate::antigravity::TUI_THINKING_LEVELS.len()];
                self.thinking_level = next.to_owned();
                self.push_chat_line(&format!("[thinking] level={next}"));
                SlashCommandResult::ThinkingCycled(next.to_owned())
            }
            "/aux" => {
                self.aux_tab_index =
                    (self.aux_tab_index + 1) % crate::antigravity::TUI_AUX_TABS.len();
                let label = crate::antigravity::TUI_AUX_TABS[self.aux_tab_index];
                self.overlay = TuiOverlay::AuxPane;
                SlashCommandResult::AuxTabCycled(label.to_owned())
            }
            "/ide" => {
                if rest.eq_ignore_ascii_case("toggle") || rest.eq_ignore_ascii_case("split") {
                    let mode = self.toggle_ide_layout();
                    self.push_chat_line(&format!("[layout] {mode:?}"));
                    SlashCommandResult::None
                } else if rest.eq_ignore_ascii_case("minimal") || rest.eq_ignore_ascii_case("chat")
                {
                    self.layout_mode = LayoutMode::Minimal;
                    self.push_chat_line("[layout] Minimal chat mode.");
                    SlashCommandResult::None
                } else if rest.eq_ignore_ascii_case("full") {
                    self.layout_mode = LayoutMode::Full;
                    self.push_chat_line("[layout] Full 5-pane IDE split.");
                    SlashCommandResult::None
                } else {
                    self.layout_mode = LayoutMode::Full;
                    self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Tasks);
                    SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Tasks)
                }
            }
            "/tasks" => {
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Tasks);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Tasks)
            }
            "/problems" => {
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Problems);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Problems)
            }
            "/keybindings" => {
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Keybindings);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Keybindings)
            }
            "/trust" => {
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Trust);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Trust)
            }
            "/import-vscode" => {
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::ImportVsCode);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::ImportVsCode)
            }
            "/zen" => {
                self.zen_mode = !self.zen_mode;
                self.push_chat_line(&format!(
                    "[zen] {}",
                    if self.zen_mode { "ON" } else { "OFF" }
                ));
                SlashCommandResult::ZenModeToggled(self.zen_mode)
            }
            "/browser" => SlashCommandResult::BrowserCmd(rest.to_owned()),
            "/spaces" | "/space" => SlashCommandResult::SpacesCmd(rest.to_owned()),
            "/viewport" => SlashCommandResult::ViewportCmd(rest.to_owned()),
            "/tools" | "/tool" => {
                let arg = rest.trim().to_ascii_lowercase();
                if arg.is_empty() || arg == "list" {
                    let all_tools = [
                        srx_kit::ToolId::OpenFile,
                        srx_kit::ToolId::Review,
                        srx_kit::ToolId::Terminal,
                        srx_kit::ToolId::Browser,
                        srx_kit::ToolId::Media,
                        srx_kit::ToolId::Plugins,
                        srx_kit::ToolId::BackgroundTasks,
                        srx_kit::ToolId::BlockStack,
                    ];
                    let summary = all_tools
                        .iter()
                        .map(|tool| {
                            let cap = srx_kit::surface_tool_capability(
                                srx_kit::SurfaceToolKind::Tui,
                                *tool,
                            );
                            format!("{}={cap:?}", tool.slug())
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    self.push_chat_line(&format!("[tools] {summary}"));
                    SlashCommandResult::None
                } else if let Some(tool) = srx_kit::ToolId::from_legacy_slug(&arg) {
                    self.open_tool(tool)
                } else {
                    self.push_chat_line(
                        "[tools] usage: /tools [open_file|review|terminal|browser|media|plugins|background_tasks|block_stack]",
                    );
                    SlashCommandResult::None
                }
            }
            "/media" => SlashCommandResult::MediaPreviewCmd(rest.to_owned()),
            "/design" => SlashCommandResult::DesignCmd(rest.to_owned()),
            "/eval" => {
                self.overlay = TuiOverlay::EvalGate;
                self.push_chat_line("[eval] Opened Structured Output & Eval Gate overlay.");
                SlashCommandResult::OpenedEvalGate
            }
            "/id" | "/identity" => {
                if rest.trim().is_empty() {
                    self.overlay = TuiOverlay::Identity;
                    self.push_chat_line("[id] Opened read-only Sharbh Identity overlay.");
                    SlashCommandResult::OpenedIdentity
                } else {
                    SlashCommandResult::IdentityCmd(rest.trim().to_owned())
                }
            }
            "/usage" => SlashCommandResult::UsageCmd,
            "/quota" => SlashCommandResult::QuotaCmd,
            "/accounts" => SlashCommandResult::AccountsCmd(rest.to_owned()),
            "/blobs" => SlashCommandResult::BlobsCmd(rest.to_owned()),
            "/thread" => SlashCommandResult::ThreadCmd(rest.to_owned()),
            "/model" => SlashCommandResult::ModelCmd(rest.to_owned()),
            "/handoff" => SlashCommandResult::HandoffCmd(rest.to_owned()),
            "/checkpoint" => SlashCommandResult::CheckpointCmd(rest.to_owned()),
            "/checkpoints" => SlashCommandResult::CheckpointsCmd,
            "/queue" => SlashCommandResult::QueueCmd,
            "/revert" => SlashCommandResult::RevertCmd(rest.to_owned()),
            "/commit" => SlashCommandResult::CommitCmd(rest.to_owned()),
            "/push" => SlashCommandResult::PushCmd(rest.to_owned()),
            "/pr" => SlashCommandResult::PrDraftCmd(rest.to_owned()),
            "/connect" => SlashCommandResult::ConnectCmd(rest.to_owned()),
            "/roam" | "/place" | "/thing" | "/invite" | "/roles" | "/inbox" | "/steps"
            | "/info" | "/chatmode" | "/presence" | "/read-mark" | "/roam-handoff"
            | "/search-msg" | "/onboard" | "/apply" | "/plugins" | "/docs" | "/canvas" => {
                SlashCommandResult::RoamCmd(format!("{cmd} {rest}").trim().to_owned())
            }
            "/replay" | "/outbox" | "/rules" => {
                SlashCommandResult::FrontierCmd(format!("{cmd} {rest}").trim().to_owned())
            }
            "/zed" => {
                let msg = match self.zed_delta.run_zed_command(rest, false) {
                    Ok(line) => line,
                    Err(err) => format!("[zed] error: {err}"),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::ZedCmd(msg)
            }
            "/delta" => {
                let msg = match self.zed_delta.run_delta_command(rest, false) {
                    Ok(line) => line,
                    Err(err) => format!("[delta] error: {err}"),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::DeltaCmd(rest.to_owned())
            }
            "/collab" => SlashCommandResult::CollabCmd(rest.to_owned()),
            "/distraction-free" => {
                self.editor.distraction_free = !self.editor.distraction_free;
                self.zen_mode = self.editor.distraction_free;
                let msg = format!(
                    "[editor] distraction-free={}",
                    if self.editor.distraction_free {
                        "on"
                    } else {
                        "off"
                    }
                );
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/goto" => {
                let target = rest.trim();
                let msg = if target.starts_with("srx-ref://") {
                    match self.open_ref_uri(target) {
                        Ok(uri) => format!("[ref] opened {uri}"),
                        Err(err) => format!("[ref] error: {err}"),
                    }
                } else {
                    match self.editor.goto_compound(rest) {
                        Ok(line) => format!("[editor] {line}"),
                        Err(err) => format!("[editor] goto error: {err}"),
                    }
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/find" => {
                let msg = match self.editor.find_regex(rest, false) {
                    Ok(n) => format!("[editor] find matches={n}"),
                    Err(err) => format!("[editor] find error: {err}"),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/replace" => {
                let mut parts = rest.splitn(2, ' ');
                let pat = parts.next().unwrap_or("");
                let rep = parts.next().unwrap_or("");
                let msg = if pat.is_empty() {
                    "[editor] usage: /replace <pattern> <replacement>".to_owned()
                } else {
                    match self.editor.replace_regex_all(pat, rep, false) {
                        Ok(n) => format!("[editor] replaced={n}"),
                        Err(err) => format!("[editor] replace error: {err}"),
                    }
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/bookmark" => {
                let line = self.editor.current_line();
                let msg = match rest.trim() {
                    "" | "toggle" => {
                        let added = self.editor.toggle_bookmark(line);
                        format!(
                            "[editor] bookmark line={} {}",
                            line + 1,
                            if added { "added" } else { "removed" }
                        )
                    }
                    "next" => match self.editor.next_bookmark(line) {
                        Some(n) => format!("[editor] next bookmark line={}", n + 1),
                        None => "[editor] no bookmarks".to_owned(),
                    },
                    "prev" => match self.editor.prev_bookmark(line) {
                        Some(n) => format!("[editor] prev bookmark line={}", n + 1),
                        None => "[editor] no bookmarks".to_owned(),
                    },
                    "select" => {
                        let count = self.editor.select_all_bookmarks();
                        format!("[editor] selected {count} bookmark cursor(s)")
                    }
                    "clear" => {
                        self.editor.clear_bookmarks();
                        "[editor] bookmarks cleared".to_owned()
                    }
                    _ => "[editor] usage: /bookmark [toggle|next|prev|select|clear]".to_owned(),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/macro" => {
                let msg = match rest.trim() {
                    "record" => {
                        let on = self.editor.toggle_macro_recording();
                        format!("[editor] macro recording={}", if on { "on" } else { "off" })
                    }
                    "play" => match self.editor.play_recorded_macro() {
                        Ok(n) => format!("[editor] macro played steps={n}"),
                        Err(err) => format!("[editor] macro error: {err}"),
                    },
                    _ => "[editor] usage: /macro [record|play]".to_owned(),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/keymap" => {
                let msg = match rest.trim().to_ascii_lowercase().as_str() {
                    "cua" => {
                        self.editor.keymap_preset = srx_kit::KeymapPreset::Cua;
                        self.editor.set_keymap_mode(srx_editor::KeymapMode::Cua);
                        "[editor] keymap=cua".to_owned()
                    }
                    "sublime" => {
                        self.editor.keymap_preset = srx_kit::KeymapPreset::Sublime;
                        self.editor.set_keymap_mode(srx_editor::KeymapMode::Cua);
                        "[editor] keymap=sublime".to_owned()
                    }
                    "vim" => {
                        self.editor.set_keymap_mode(srx_editor::KeymapMode::Vim);
                        "[editor] keymap=vim".to_owned()
                    }
                    "helix" => {
                        self.editor.set_keymap_mode(srx_editor::KeymapMode::Helix);
                        "[editor] keymap=helix".to_owned()
                    }
                    "" => match self.editor.keymap_mode() {
                        srx_editor::KeymapMode::Vim => "[editor] keymap=vim".to_owned(),
                        srx_editor::KeymapMode::Helix => "[editor] keymap=helix".to_owned(),
                        srx_editor::KeymapMode::Cua => {
                            format!("[editor] keymap={:?}", self.editor.keymap_preset)
                        }
                    },
                    _ => "[editor] usage: /keymap [cua|sublime|vim|helix]".to_owned(),
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/snippet" => {
                let trimmed = rest.trim();
                let msg = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("list") {
                    if self.editor.imported_sublime_snippets.is_empty() {
                        "[editor] snippets: none".to_owned()
                    } else {
                        let triggers = self
                            .editor
                            .imported_sublime_snippets
                            .iter()
                            .map(|s| s.tab_trigger.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        let count = self.editor.imported_sublime_snippets.len();
                        format!("[editor] snippets ({count}): {triggers}")
                    }
                } else {
                    let trigger = trimmed
                        .strip_prefix("expand ")
                        .map(str::trim)
                        .unwrap_or(trimmed);
                    if trigger.is_empty() {
                        "[editor] usage: /snippet [list|expand <trigger>|<trigger>]".to_owned()
                    } else {
                        match self.editor.expand_sublime_snippet(trigger) {
                            Ok(_) => format!("[editor] expanded snippet={trigger}"),
                            Err(err) => format!("[editor] snippet error: {err}"),
                        }
                    }
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/color-scheme" => {
                let trimmed = rest.trim();
                let msg = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("show") {
                    if let Some(scheme) = &self.editor.imported_sublime_color_scheme {
                        let wcag = match scheme.wcag_aa_globals_ok {
                            Some(true) => "pass",
                            Some(false) => "fail",
                            None => "n/a",
                        };
                        format!("[editor] color-scheme={} wcag_aa={wcag}", scheme.name)
                    } else {
                        "[editor] color-scheme: none".to_owned()
                    }
                } else if trimmed.eq_ignore_ascii_case("clear") {
                    self.editor.imported_sublime_color_scheme = None;
                    "[editor] color-scheme cleared".to_owned()
                } else {
                    "[editor] usage: /color-scheme [show|clear]".to_owned()
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/sublime" => {
                let trimmed = rest.trim();
                let msg = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("status") {
                    format!(
                        "[editor] sublime keymap={:?} snippets={} color_scheme={} rules={}",
                        self.editor.keymap_preset,
                        self.editor.imported_sublime_snippets.len(),
                        self.editor
                            .imported_sublime_color_scheme
                            .as_ref()
                            .map_or("none", |s| s.name.as_str()),
                        self.editor.imported_sublime_rules.len()
                    )
                } else if trimmed.eq_ignore_ascii_case("reload") || trimmed.starts_with("reload ") {
                    let raw_path = trimmed
                        .strip_prefix("reload")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(".srx/sublime.toml");
                    match self
                        .editor
                        .reload_sublime_bundle_from_path(std::path::Path::new(raw_path))
                    {
                        Ok(n) => format!("[editor] reloaded sublime bundle entries={n}"),
                        Err(err) => format!("[editor] sublime reload error: {err}"),
                    }
                } else {
                    "[editor] usage: /sublime [status|reload [path]]".to_owned()
                };
                self.push_chat_line(&msg);
                SlashCommandResult::EditorCmd(msg)
            }
            "/clear" | "/new" => {
                self.chat_lines.clear();
                self.push_chat_line("[session] Started fresh conversation.");
                SlashCommandResult::ClearedTranscript
            }
            "/help" => {
                self.push_chat_line(
                    "Commands: /plan /fast /goal /compact /btw /diff /agents /tools /swarm /thread /model /handoff /checkpoint /checkpoints /queue /revert /commit /push /pr /connect /schedule /fork /learn /grill-me /add-dir /usage /quota /accounts /config /plugin /marketplace /browser /media /design /roam /place /thing /invite /roles /inbox /canvas /steps /info /chatmode /presence /roam-handoff /search-msg /onboard /apply /plugins /docs /clear /exit",
                );
                SlashCommandResult::ShowHelp
            }
            "/exit" | "/quit" => SlashCommandResult::RequestedExit,
            // The parser above runs these commands, so only refused arguments come here.
            "/goal" | "/loop" => {
                self.push_chat_line(&format!(
                    "[goal] {swarm_error} (usage: {cmd} <task> --verify <command>)"
                ));
                SlashCommandResult::None
            }
            "/hyperplan" | "/brainstorm" | "/map" | "/scout" | "/work" => {
                let name = cmd.trim_start_matches('/');
                self.push_chat_line(&format!("[{name}] {swarm_error}"));
                SlashCommandResult::None
            }
            "/swarm" => {
                self.push_chat_line(
                    "[swarm] usage: /hyperplan, /map or /scout <topic>, or /goal <task> --verify <command> (/agents shows the runs)",
                );
                SlashCommandResult::None
            }
            _ => SlashCommandResult::Unknown,
        }
    }

    /// Scrubs terminal escape sequences, Bidi controls, and secret tokens (`K-INV-12`).
    pub fn scrub_text(&self, input: &str) -> String {
        let sanitized = sanitize_terminal_text(input);
        let (clean, _) = self.secrets.redact(&sanitized);
        clean
    }

    /// Parses and locally dispatches an internal `srx-ref://` jump URI.
    pub fn open_ref_uri(&mut self, raw: &str) -> Result<srx_kit::SrxRefUri, String> {
        let uri = srx_kit::SrxRefUri::parse(raw).map_err(|e| e.to_string())?;
        match &uri {
            srx_kit::SrxRefUri::Note { .. } => {
                self.outliner.open_note_ref(&uri)?;
                self.outliner.block_stack_modal_open = true;
                self.active_tool = srx_kit::ToolId::BlockStack;
            }
            srx_kit::SrxRefUri::Tool { tool } => {
                let _ = self.open_tool(*tool);
            }
            srx_kit::SrxRefUri::File { rel_path, line, .. } => {
                self.outliner.active = false;
                let _ = self.open_tool(srx_kit::ToolId::OpenFile);
                let target = match line {
                    Some(ln) => format!("{rel_path}:{ln}"),
                    None => rel_path.clone(),
                };
                let _ = self.editor.goto_compound(&target);
            }
            srx_kit::SrxRefUri::DiffHunk { .. } | srx_kit::SrxRefUri::DeltaOp { .. } => {
                self.outliner.active = false;
                let _ = self.open_tool(srx_kit::ToolId::Review);
            }
            srx_kit::SrxRefUri::Pty { .. } => {
                self.outliner.active = false;
                let _ = self.open_tool(srx_kit::ToolId::Terminal);
            }
            srx_kit::SrxRefUri::ThreadTurn { .. } => {
                self.outliner.active = false;
                self.active_pane = TuiPane::ChatPty;
                self.overlay = TuiOverlay::None;
            }
        }
        Ok(uri)
    }

    /// Routes a canonical [`srx_kit::ToolId`] onto the matching `srx-tui` pane or overlay (`design/workbench.md` Wave 3).
    pub fn open_tool(&mut self, tool: srx_kit::ToolId) -> SlashCommandResult {
        let cap = srx_kit::surface_tool_capability(srx_kit::SurfaceToolKind::Tui, tool);
        self.active_tool = tool;
        match tool {
            srx_kit::ToolId::OpenFile => {
                self.active_pane = TuiPane::Editor;
                self.overlay = TuiOverlay::None;
            }
            srx_kit::ToolId::Review => {
                self.active_pane = TuiPane::DiffReview;
                self.overlay = TuiOverlay::None;
            }
            srx_kit::ToolId::Terminal => {
                self.active_pane = TuiPane::ChatPty;
                self.overlay = TuiOverlay::None;
            }
            srx_kit::ToolId::Browser | srx_kit::ToolId::Media => {
                self.overlay = TuiOverlay::AuxPane;
                self.aux_tab_index = 2;
            }
            srx_kit::ToolId::Plugins => {
                self.overlay = TuiOverlay::Plugins;
            }
            srx_kit::ToolId::BackgroundTasks => {
                self.overlay = TuiOverlay::AuxPane;
                self.aux_tab_index = 1;
            }
            srx_kit::ToolId::BlockStack => {
                self.outliner.active = true;
                self.outliner.block_stack_modal_open = true;
            }
        }
        self.push_chat_line(&format!("[tools] {} ({cap:?})", tool.slug()));
        SlashCommandResult::OpenedTool(tool)
    }

    /// Opens an interactive single-select AskQuestion overlay.
    pub fn open_question(&mut self, question: impl Into<String>, options: Vec<String>) {
        self.pending_question = Some(crate::antigravity::PendingQuestionState {
            question: self.scrub_single_line(&question.into()),
            options: options
                .into_iter()
                .take(8)
                .map(|o| self.scrub_single_line(&o))
                .collect(),
            selected: 0,
        });
        self.overlay = TuiOverlay::AskQuestion;
    }

    /// Selects an option on the open AskQuestion overlay and closes it.
    pub fn answer_question(&mut self, index: usize) -> Option<String> {
        let q = self.pending_question.take()?;
        let choice = q.options.get(index).cloned();
        if let Some(ref c) = choice {
            self.push_chat_line(&format!("[question] Selected: {c}"));
        }
        if self.overlay == TuiOverlay::AskQuestion {
            self.overlay = TuiOverlay::None;
        }
        choice
    }

    /// Dismisses any pending AskQuestion overlay.
    pub fn dismiss_question(&mut self) {
        self.pending_question = None;
        if self.overlay == TuiOverlay::AskQuestion {
            self.overlay = TuiOverlay::None;
        }
    }

    pub(crate) fn scrub_single_line(&self, input: &str) -> String {
        self.scrub_text(input).replace(['\n', '\t'], " ")
    }

    /// Appends one scrubbed single-line entry into `chat_lines`, keeping at most 256 entries.
    pub fn push_chat_line(&mut self, line: &str) {
        let clean = self.scrub_single_line(line);
        self.push_chat_entry(clean);
    }

    /// Appends one scrubbed entry that keeps its line breaks, for the text of a message.
    pub(crate) fn push_chat_text(&mut self, text: &str) {
        let clean = self.scrub_text(text);
        self.push_chat_entry(clean);
    }

    fn push_chat_entry(&mut self, clean: String) {
        const MAX_CHAT_LINES: usize = 256;
        self.chat_lines.push(clean);
        self.lines_after_answer = self.lines_after_answer.saturating_add(1);
        if self.chat_lines.len() > MAX_CHAT_LINES {
            let overflow = self.chat_lines.len() - MAX_CHAT_LINES;
            if !self.chat_follow_tail {
                // Keep the read position on the same content when old entries leave
                // the front: drop the scroll offset by the wrapped rows they held, so
                // the view does not jump while the user is scrolled up.
                let inner_w = self.chat_inner_width.get().max(1);
                let dropped_rows: usize = self.chat_lines[..overflow]
                    .iter()
                    .flat_map(|l| l.split('\n'))
                    .map(|l| {
                        srx_kit::text::display_cell_width(l)
                            .max(1)
                            .div_ceil(inner_w)
                    })
                    .sum();
                self.chat_scroll_offset = self.chat_scroll_offset.saturating_sub(dropped_rows);
            }
            self.chat_lines.drain(0..overflow);
        }
    }

    /// Records the latest quota summary and optional pool status, emitting one
    /// zero-PII rotation line in chat whenever the active account fingerprint changes.
    pub fn observe_quota_pool(
        &mut self,
        quota: srx_proto::QuotaSummaryResp,
        pool: Option<srx_proto::PoolStatusResp>,
    ) {
        if let Some(fp) = quota.active_account_fp.as_deref().filter(|s| !s.is_empty()) {
            let prov = quota.active_provider.as_deref().unwrap_or("provider");
            let now_ns = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
            )
            .unwrap_or(i64::MAX);
            if let Some((prev_prov, prev_fp)) = self.last_active_quota_account.as_ref()
                && (prev_fp != fp || prev_prov != prov)
            {
                let prev_acct = pool.as_ref().or(self.pool_status.as_ref()).and_then(|p| {
                    p.accounts
                        .iter()
                        .find(|a| a.account_fp == *prev_fp && a.provider == *prev_prov)
                        .or_else(|| p.accounts.iter().find(|a| a.account_fp == *prev_fp))
                });
                let reason = if let Some(acct) = prev_acct {
                    let eff = srx_proto::effective_pool_account_status(acct, now_ns);
                    if let Some(code) = acct.reason_code.as_deref().filter(|s| !s.is_empty()) {
                        code
                    } else if eff == "quarantined" {
                        "quarantined"
                    } else if matches!(eff, "reauth_required" | "auth_expired") {
                        eff
                    } else if eff == "cooldown" {
                        "cooldown"
                    } else if acct.draining {
                        "draining"
                    } else {
                        "pool_rotation"
                    }
                } else {
                    "pool_rotation"
                };
                self.push_chat_line(&format!(
                    "[quota] rotated {prev_prov}/{prev_fp} -> {prov}/{fp} ({reason})"
                ));
            }
            self.last_active_quota_account = Some((prov.to_owned(), fp.to_owned()));
        }
        self.quota_summary = Some(quota);
        if let Some(p) = pool {
            self.pool_status = Some(p);
        }
    }
}

fn resolve_initial_density(
    user_density: Option<srx_kit::UiDensity>,
    env_density: Option<&str>,
) -> (srx_kit::UiDensity, srx_kit::DensitySource) {
    if let Some(raw) = env_density
        && let Some(density) = srx_kit::UiDensity::parse_str(raw)
    {
        return (density, srx_kit::DensitySource::Env);
    }
    if let Some(density) = user_density {
        return (density, srx_kit::DensitySource::UserGlobal);
    }
    (
        srx_kit::CANONICAL_SURFACE_DEFAULTS.density,
        srx_kit::DensitySource::Default,
    )
}

#[cfg(test)]
mod ide_dx_tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn ide_workbench_slash_commands_and_zen_mode_render() {
        let mut app = TuiApp::new();
        let ctx = srx_kernel::PathRedactionContext::default();
        for (cmd, expected_tab) in [
            ("/ide", IdeOverlayTab::Tasks),
            ("/tasks", IdeOverlayTab::Tasks),
            ("/problems", IdeOverlayTab::Problems),
            ("/keybindings", IdeOverlayTab::Keybindings),
            ("/trust", IdeOverlayTab::Trust),
            ("/import-vscode", IdeOverlayTab::ImportVsCode),
        ] {
            let res = app.handle_slash_command(cmd, ctx.clone());
            assert_eq!(res, SlashCommandResult::OpenedIdeWorkbench(expected_tab));
            assert_eq!(app.overlay, TuiOverlay::IdeWorkbench(expected_tab));
        }

        assert_eq!(
            app.handle_slash_command("/zen", ctx.clone()),
            SlashCommandResult::ZenModeToggled(true)
        );
        assert!(app.zen_mode);
        let backend = TestBackend::new(100, 32);
        let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
        terminal
            .draw(|f| crate::render::render_app(f, &app))
            .unwrap_or_else(|e| panic!("draw: {e}"));
        assert_eq!(
            app.handle_slash_command("/zen", ctx),
            SlashCommandResult::ZenModeToggled(false)
        );
        assert!(!app.zen_mode);
    }

    #[test]
    fn tui_wave3_tool_router_and_slash_command() {
        let mut app = TuiApp::new();
        let ctx = srx_kernel::PathRedactionContext::default();

        // No-arg /tools lists all 8 canonical slugs and TUI capability tiers.
        let list_res = app.handle_slash_command("/tools", ctx.clone());
        assert_eq!(list_res, SlashCommandResult::None);
        let list_line = app.chat_lines.last().map(String::as_str).unwrap_or("");
        for slug in [
            "open_file=Native",
            "review=Native",
            "terminal=Native",
            "browser=TextFallback",
            "media=TextFallback",
            "plugins=Native",
            "background_tasks=Native",
            "block_stack=Native",
        ] {
            assert!(
                list_line.contains(slug),
                "expected {slug} in /tools output: {list_line}"
            );
        }

        // Invalid slug logs usage and keeps active_tool unchanged.
        let bad_res = app.handle_slash_command("/tools bogus", ctx.clone());
        assert_eq!(bad_res, SlashCommandResult::None);
        assert_eq!(app.active_tool, srx_kit::ToolId::Review);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("usage: /tools"))
        );

        // Route every canonical ToolId variant via /tools <slug>.
        let cases = [
            ("open_file", srx_kit::ToolId::OpenFile),
            ("review", srx_kit::ToolId::Review),
            ("terminal", srx_kit::ToolId::Terminal),
            ("browser", srx_kit::ToolId::Browser),
            ("media", srx_kit::ToolId::Media),
            ("plugins", srx_kit::ToolId::Plugins),
            ("background_tasks", srx_kit::ToolId::BackgroundTasks),
            ("block_stack", srx_kit::ToolId::BlockStack),
        ];
        for (slug, tool) in cases {
            let res = app.handle_slash_command(&format!("/tools {slug}"), ctx.clone());
            assert_eq!(res, SlashCommandResult::OpenedTool(tool));
            assert_eq!(app.active_tool, tool);
            match tool {
                srx_kit::ToolId::OpenFile => {
                    assert_eq!(app.active_pane, TuiPane::Editor);
                    assert_eq!(app.overlay, TuiOverlay::None);
                }
                srx_kit::ToolId::Review => {
                    assert_eq!(app.active_pane, TuiPane::DiffReview);
                    assert_eq!(app.overlay, TuiOverlay::None);
                }
                srx_kit::ToolId::Terminal => {
                    assert_eq!(app.active_pane, TuiPane::ChatPty);
                    assert_eq!(app.overlay, TuiOverlay::None);
                }
                srx_kit::ToolId::Browser | srx_kit::ToolId::Media => {
                    assert_eq!(app.overlay, TuiOverlay::AuxPane);
                    assert_eq!(app.aux_tab_index, 2);
                }
                srx_kit::ToolId::Plugins => {
                    assert_eq!(app.overlay, TuiOverlay::Plugins);
                }
                srx_kit::ToolId::BackgroundTasks => {
                    assert_eq!(app.overlay, TuiOverlay::AuxPane);
                    assert_eq!(app.aux_tab_index, 1);
                }
                srx_kit::ToolId::BlockStack => {
                    assert!(app.outliner.active);
                    assert!(app.outliner.block_stack_modal_open);
                }
            }
        }
    }

    #[test]
    fn approval_modal_enforces_non_reversible_500ms_dwell() {
        let make_card = |reversible: bool, arming_deadzone_ms: u32| ApprovalCard {
            request_id: [1u8; 16],
            session_id: srx_proto::SessionId([2u8; 16]),
            worktree_label: "wt-main".to_owned(),
            agent_label: "agent-1".to_owned(),
            action_digest: ContentDigest([3u8; 32]),
            challenge_nonce: [4u8; 32],
            card_display_digest: srx_proto::Sha256Digest([5u8; 32]),
            determining_policy_ids: vec!["inv-5".to_owned()],
            scope_summary: "delete prod dir".to_owned(),
            command_preview: "rm -rf dist".to_owned(),
            diff_hunks: Vec::new(),
            impacted_file_count: 1,
            impacted_symbol_count: 0,
            top_impacted_paths: vec!["dist/".to_owned()],
            action_risk: 3,
            reversible,
            tainted: false,
            session_scope_eligible: false,
            prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
            arming_deadzone_ms,
            expires_ns: 9_999_999_999,
        };

        let mut modal = ApprovalModal::new(make_card(false, 400));
        assert_eq!(modal.required_dwell_ms(), 500);
        // Default index 2 is Deny, allowed immediately at 0 ms.
        assert_eq!(
            modal.confirm_with_dwell(0),
            Ok(ApprovalDecisionOption::Deny)
        );
        assert!(!modal.dwell_hint_visible);

        // AllowOnce at 0 ms and 499 ms is blocked and sets dwell hint.
        let mut modal = ApprovalModal::new(make_card(false, 400));
        modal.selected_index = 0;
        assert_eq!(modal.confirm_with_dwell(0), Err(500));
        assert!(modal.dwell_hint_visible);
        assert!(modal.chosen.is_none());
        assert_eq!(modal.confirm_with_dwell(499), Err(1));
        assert!(modal.dwell_hint_visible);
        assert_eq!(
            modal.confirm_with_dwell(500),
            Ok(ApprovalDecisionOption::AllowOnce)
        );
        assert!(!modal.dwell_hint_visible);

        // Reversible card allows immediately at 0 ms.
        let mut rev = ApprovalModal::new(make_card(true, 400));
        assert_eq!(rev.required_dwell_ms(), 0);
        rev.selected_index = 0;
        assert_eq!(
            rev.confirm_with_dwell(0),
            Ok(ApprovalDecisionOption::AllowOnce)
        );
        assert!(!rev.dwell_hint_visible);
    }

    #[test]
    fn approval_modal_from_pending_record_preserves_exact_id_digest_and_non_reversible_dwell() {
        let digest = [0xABu8; 32];
        let rec = srx_proto::PendingApprovalRecord {
            id: "01948b5f-1111-7222-8333-444455556666".to_owned(),
            session_id: Some("sess-42".to_owned()),
            title: "run_command: rm -rf build (tainted)".to_owned(),
            scope: "ExecCommand:Tool:rm".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: Some("turn-1".to_owned()),
            action_digest: None,
            action_risk: Some("destructive".to_owned()),
            payload_blake3: Some(digest),
            assurance_ext: None,
        };
        let modal = ApprovalModal::from_pending_record(&rec);
        assert_eq!(
            modal.daemon_approval_id.as_deref(),
            Some("01948b5f-1111-7222-8333-444455556666")
        );
        assert_eq!(modal.payload_blake3, Some(digest));
        assert!(!modal.card.reversible);
        assert!(modal.card.tainted);
        assert_eq!(modal.card.action_risk, 3);
        assert_eq!(modal.required_dwell_ms(), 500);
        assert_eq!(modal.selected_index, 2);
    }

    #[test]
    fn sanitize_terminal_text_strips_c1_sequences_and_invisible_format_before_redact() {
        let dirty = "ok\u{009B}31m!\u{009D}52;c;abc\u{009C}a\u{3164}b\u{200B}c\u{E0001}d";
        assert_eq!(sanitize_terminal_text(dirty), "ok!abcd");

        let app = TuiApp::new();
        let split_tok =
            "token=ghp\u{009B}31m_\u{200B}a1b2c3d4e5f6\u{3164}g7h8i9j0k1l2m3n4o5p6".to_owned();
        let scrubbed = app.scrub_text(&split_tok);
        assert!(
            !scrubbed.contains("ghp_"),
            "must redact split token: {scrubbed}"
        );
        assert!(
            scrubbed.contains("[REDACTED"),
            "expected redaction marker: {scrubbed}"
        );
    }

    #[test]
    fn goto_routes_srx_ref_uri_and_rejects_hostile_input() {
        let ctx = PathRedactionContext::default();
        let mut app = TuiApp::new();
        let res = app.handle_slash_command("/goto srx-ref://note/Architecture#blk-7", ctx.clone());
        assert!(
            matches!(res, SlashCommandResult::EditorCmd(ref msg) if msg.contains("[ref] opened"))
        );
        assert!(app.outliner.active);
        assert!(app.outliner.block_stack_modal_open);
        assert_eq!(app.active_tool, srx_kit::ToolId::BlockStack);

        let res = app.handle_slash_command("/goto srx-ref://tool/review", ctx.clone());
        assert!(
            matches!(res, SlashCommandResult::EditorCmd(ref msg) if msg.contains("[ref] opened"))
        );
        assert_eq!(app.active_pane, TuiPane::DiffReview);

        let mut isolated = TuiApp::new();
        let res = isolated.handle_slash_command("/goto srx-ref://file/wt-1/../.env", ctx);
        assert!(
            matches!(res, SlashCommandResult::EditorCmd(ref msg) if msg.contains("[ref] error:"))
        );
        assert!(!isolated.outliner.active);
        assert_ne!(isolated.active_pane, TuiPane::Editor);
    }

    #[test]
    fn tui_slash_sublime_snippet_and_color_scheme_commands() {
        let ctx = PathRedactionContext::default();
        let mut app = TuiApp::new();

        let res = app.handle_slash_command("/snippet", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] snippets: none"
        ));

        let res = app.handle_slash_command("/color-scheme", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] color-scheme: none"
        ));

        let xml = "<snippet><content><![CDATA[fn ${1:run}() {$0}]]></content><tabTrigger>fnr</tabTrigger></snippet>";
        app.editor
            .import_sublime_snippet(xml)
            .unwrap_or_else(|e| panic!("import snippet failed: {e}"));
        let scheme = r##"{
            "name": "TuiContrast",
            "globals": { "background": "#101010", "foreground": "#F0F0F0" },
            "rules": []
        }"##;
        app.editor
            .import_sublime_color_scheme(scheme)
            .unwrap_or_else(|e| panic!("import color scheme failed: {e}"));

        let res = app.handle_slash_command("/snippet list", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] snippets (1): fnr"
        ));

        let res = app.handle_slash_command("/snippet expand fnr", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] expanded snippet=fnr"
        ));
        assert!(app.editor.text().contains("fn run() {}"));

        let res = app.handle_slash_command("/snippet missing", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg.contains("[editor] snippet error:")
        ));

        let res = app.handle_slash_command("/color-scheme show", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] color-scheme=TuiContrast wcag_aa=pass"
        ));

        let res = app.handle_slash_command("/color-scheme bad", ctx.clone());
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] usage: /color-scheme [show|clear]"
        ));

        let res = app.handle_slash_command("/color-scheme clear", ctx);
        assert!(matches!(
            res,
            SlashCommandResult::EditorCmd(ref msg) if msg == "[editor] color-scheme cleared"
        ));
        assert!(app.editor.imported_sublime_color_scheme.is_none());
    }

    #[test]
    fn tui_app_takes_ptc_resume_rollback_and_builds_read_span() {
        let sid = srx_proto::SessionId([0x08; 16]);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "http_post".to_owned(),
                server_id: None,
                resource_path: "https://example.test".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Approve external write".to_owned(),
                expires_ns: 99_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 12,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 50,
                host_calls_used: 1,
                peak_heap_bytes: 1_024,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::ToolOutput,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 128,
                    trust_rank: srx_proto::TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 12,
                    session_id: sid,
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }),
            },
        };
        let mut app = TuiApp::new();
        app.apply_ptc_run_rep(&rep);
        assert!(app.has_pending_approval());
        assert!(app.diff_review.active_toast.is_some());
        if let Some(vm) = app.ptc_trace.as_mut() {
            vm.attach_spilled_slot(0, 5);
        }
        assert_eq!(
            app.build_ptc_read_span_request(sid, 0).map(|r| r.slot_id),
            Some(5)
        );
        assert!(app.take_ptc_resume_request(sid, false).is_some());
        assert!(!app.has_pending_approval());
        assert!(app.take_ptc_rollback_request().is_some());
        assert!(app.diff_review.active_toast.is_none());
    }

    #[test]
    fn ptc_slash_command_routes_subcommands() {
        let mut app = TuiApp::new();
        assert_eq!(
            app.handle_slash_command("/ptc status", PathRedactionContext::default()),
            SlashCommandResult::PtcCmd("status".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/ptc approve", PathRedactionContext::default()),
            SlashCommandResult::PtcCmd("approve".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/ptc undo", PathRedactionContext::default()),
            SlashCommandResult::PtcCmd("undo".to_owned())
        );
    }

    #[test]
    fn tui_slash_sublime_reload_from_disk_and_reject_symlink() {
        let dir = std::env::temp_dir().join(format!("srx-tui-sublime-w5e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let ctx = PathRedactionContext::default();
        let mut app = TuiApp::new();

        let status = app.handle_slash_command("/sublime status", ctx.clone());
        assert!(matches!(
            status,
            SlashCommandResult::EditorCmd(ref msg)
                if msg.contains("[editor] sublime keymap=") && msg.contains("snippets=0") && msg.contains("color_scheme=none")
        ));

        let missing = dir.join("missing.toml");
        let missing_res = app.handle_slash_command(
            &format!("/sublime reload {}", missing.display()),
            ctx.clone(),
        );
        assert!(matches!(
            missing_res,
            SlashCommandResult::EditorCmd(ref msg)
                if msg == "[editor] reloaded sublime bundle entries=0"
        ));

        let valid = dir.join("sublime.toml");
        let valid_toml = r##"
[[snippets]]
tab_trigger = "t5e"
content = "fn t5e() {}"

[[color_schemes]]
name = "TuiWave5E"
[color_schemes.globals]
background = "#101018"
foreground = "#f0f0f8"
"##;
        std::fs::write(&valid, valid_toml).unwrap_or_else(|e| panic!("write valid: {e}"));
        let reload_res =
            app.handle_slash_command(&format!("/sublime reload {}", valid.display()), ctx.clone());
        assert!(matches!(
            reload_res,
            SlashCommandResult::EditorCmd(ref msg)
                if msg == "[editor] reloaded sublime bundle entries=2"
        ));
        assert_eq!(app.editor.imported_sublime_snippets.len(), 1);
        assert_eq!(
            app.editor
                .imported_sublime_color_scheme
                .as_ref()
                .map(|s| s.name.as_str()),
            Some("TuiWave5E")
        );

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&valid, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            let link_res = app
                .handle_slash_command(&format!("/sublime reload {}", link.display()), ctx.clone());
            assert!(matches!(
                link_res,
                SlashCommandResult::EditorCmd(ref msg)
                    if msg.contains("[editor] sublime reload error:")
            ));
        }

        let bad = app.handle_slash_command("/sublime unknown", ctx);
        assert!(matches!(
            bad,
            SlashCommandResult::EditorCmd(ref msg)
                if msg == "[editor] usage: /sublime [status|reload [path]]"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_theme_polarity_defaults_to_system_and_scales_pill_padding() {
        let mut app = TuiApp::new();
        assert_eq!(app.theme_polarity, srx_kit::ThemePolarityMode::System);
        app.os_prefers_dark = false;
        app.set_theme_polarity(srx_kit::ThemePolarityMode::System);
        assert_eq!(
            app.theme.selection.id,
            srx_icons::theme::ThemeId::SharbhLight
        );
        app.os_prefers_dark = true;
        app.set_theme_polarity(srx_kit::ThemePolarityMode::System);
        assert_eq!(
            app.theme.selection.id,
            srx_icons::theme::ThemeId::SharbhDark
        );
        assert_eq!(
            app.cycle_theme_polarity(),
            srx_kit::ThemePolarityMode::Light
        );
        assert_eq!(
            app.theme.selection.id,
            srx_icons::theme::ThemeId::SharbhLight
        );
        assert_eq!(app.cycle_theme_polarity(), srx_kit::ThemePolarityMode::Dark);
        assert_eq!(
            app.theme.selection.id,
            srx_icons::theme::ThemeId::SharbhDark
        );
        assert_eq!(
            app.cycle_theme_polarity(),
            srx_kit::ThemePolarityMode::System
        );

        app.set_density(srx_kit::UiDensity::Comfortable);
        assert_eq!(
            app.pill_padding_metrics(60, 20),
            srx_kit::pill_padding_metrics(srx_kit::UiDensity::Compact)
        );
        assert_eq!(
            app.pill_padding_metrics(80, 24),
            srx_kit::pill_padding_metrics(srx_kit::UiDensity::Normal)
        );
        assert_eq!(
            app.pill_padding_metrics(140, 44),
            srx_kit::pill_padding_metrics(srx_kit::UiDensity::Comfortable)
        );
    }

    #[test]
    fn tui_community_themes_preserve_family_across_polarity_and_cvd() {
        use srx_icons::community::{CommunityThemeId, ThemeRef};
        let mut app = TuiApp::new();
        for slug in [
            "catppuccin",
            "nord",
            "ayu",
            "rosepine",
            "tokyonight",
            "gruvbox",
            "everforest",
            "kanagawa",
            "dracula",
            "solarized",
            "github",
            "onedark",
        ] {
            app.set_theme(slug, Some(false));
            assert!(matches!(app.theme_ref, ThemeRef::Community(_)));
        }

        app.set_theme("catppuccin-mocha", Some(true));
        app.set_theme_polarity(srx_kit::ThemePolarityMode::Light);
        assert_eq!(
            app.theme_ref,
            ThemeRef::Community(CommunityThemeId::CatppuccinLatte)
        );
        assert!(app.theme.selection.cvd_safe);
        app.set_theme_polarity(srx_kit::ThemePolarityMode::Dark);
        assert_eq!(
            app.theme_ref,
            ThemeRef::Community(CommunityThemeId::CatppuccinMocha)
        );
        assert!(app.theme.selection.cvd_safe);
    }

    #[test]
    fn roam_canvas_and_roles_slash_commands_dispatch_to_roam_cmd() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/canvas add hello", ctx.clone()),
            SlashCommandResult::RoamCmd("/canvas add hello".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/roles set global u1 viewer", ctx.clone()),
            SlashCommandResult::RoamCmd("/roles set global u1 viewer".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/thing global", ctx.clone()),
            SlashCommandResult::RoamCmd("/thing global".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/presence default", ctx.clone()),
            SlashCommandResult::RoamCmd("/presence default".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/read-mark default", ctx.clone()),
            SlashCommandResult::RoamCmd("/read-mark default".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/roam-handoff s1 done", ctx),
            SlashCommandResult::RoamCmd("/roam-handoff s1 done".to_owned())
        );
    }

    #[test]
    fn frontier_slash_commands_dispatch_to_frontier_cmd() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command(
                "/replay inspect 00112233445566778899aabbccddeeff",
                ctx.clone()
            ),
            SlashCommandResult::FrontierCmd(
                "/replay inspect 00112233445566778899aabbccddeeff".to_owned()
            )
        );
        assert_eq!(
            app.handle_slash_command("/outbox list aabbccddeeff00112233445566778899", ctx.clone()),
            SlashCommandResult::FrontierCmd(
                "/outbox list aabbccddeeff00112233445566778899".to_owned()
            )
        );
        assert_eq!(
            app.handle_slash_command("/rules list active", ctx.clone()),
            SlashCommandResult::FrontierCmd("/rules list active".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/rules promote r1", ctx.clone()),
            SlashCommandResult::FrontierCmd("/rules promote r1".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/rules quarantine r1", ctx),
            SlashCommandResult::FrontierCmd("/rules quarantine r1".to_owned())
        );
    }

    #[test]
    fn spaces_and_viewport_slash_commands_parse() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/spaces list", ctx.clone()),
            SlashCommandResult::SpacesCmd("list".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/space sync alpha", ctx.clone()),
            SlashCommandResult::SpacesCmd("sync alpha".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/viewport open vp-1 https://portal.example.com", ctx),
            SlashCommandResult::ViewportCmd("open vp-1 https://portal.example.com".to_owned())
        );
    }

    #[test]
    fn sanitize_terminal_text_strips_c1_bel_dcs_and_unicode_tags() {
        assert_eq!(sanitize_terminal_text("a\u{009B}31mb"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{009D}0;t\u{009C}b"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{0090}dcs\u{009C}b"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{0098}sos\u{009C}b"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{009E}pm\u{009C}b"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{009F}apc\u{009C}b"), "ab");
        assert_eq!(sanitize_terminal_text("a\x1bP1$q\x07b"), "ab");
        assert_eq!(sanitize_terminal_text("a\x1b_apc\x07b"), "ab");
        assert_eq!(sanitize_terminal_text("a\u{E0001}\u{200B}\u{3164}b"), "ab");
    }

    #[test]
    fn add_dir_rejects_traversal_and_invisibles_and_enforces_cap() {
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        for bad in [
            "/add-dir ../secret",
            "/add-dir foo/../../bar",
            "/add-dir dir\u{202E}x",
            "/add-dir dir\u{E0001}x",
            "/add-dir dir\x1b[31m",
        ] {
            assert_eq!(
                app.handle_slash_command(bad, ctx.clone()),
                SlashCommandResult::None,
                "expected rejection for {bad:?}"
            );
        }
        assert!(app.extra_dirs.is_empty());

        assert_eq!(
            app.handle_slash_command("/add-dir libs", ctx.clone()),
            SlashCommandResult::AddedDir("libs".to_owned())
        );
        for i in 1..MAX_TUI_EXTRA_DIRS {
            assert_eq!(
                app.handle_slash_command(&format!("/add-dir dir-{i}"), ctx.clone()),
                SlashCommandResult::AddedDir(format!("dir-{i}"))
            );
        }
        assert_eq!(app.extra_dirs.len(), MAX_TUI_EXTRA_DIRS);
        assert_eq!(
            app.handle_slash_command("/add-dir overflow", ctx),
            SlashCommandResult::None
        );
        assert_eq!(app.extra_dirs.len(), MAX_TUI_EXTRA_DIRS);
    }

    #[test]
    fn chat_scroll_follows_tail_until_paged_up_then_snaps_back() {
        let mut app = TuiApp::new();
        // 100 rows of content in a 10-row viewport: max top row is 90.
        app.set_chat_metrics(100, 10, 80);
        assert!(app.chat_follow_tail);
        assert_eq!(app.chat_scroll_row(), 90);
        assert!(!app.chat_scrolled_up());

        // One page up stops following and moves the top row up by one viewport.
        app.scroll_chat_page(-1);
        assert!(!app.chat_follow_tail);
        assert_eq!(app.chat_scroll_row(), 80);
        assert!(app.chat_scrolled_up());

        // Fresh output while scrolled up keeps the read position fixed.
        app.set_chat_metrics(130, 10, 80);
        assert_eq!(app.chat_scroll_row(), 80);
        assert!(app.chat_scrolled_up());

        // Paging to the bottom follows the tail again; the hint clears.
        app.scroll_chat_page(10);
        assert!(app.chat_follow_tail);
        assert_eq!(app.chat_scroll_row(), 120);
        assert!(!app.chat_scrolled_up());
    }

    #[test]
    fn chat_scroll_home_end_clamp_and_fit_is_noop() {
        let mut app = TuiApp::new();
        app.set_chat_metrics(50, 10, 80);
        app.chat_scroll_to_top();
        assert!(!app.chat_follow_tail);
        assert_eq!(app.chat_scroll_row(), 0);
        assert!(app.chat_scrolled_up());
        app.chat_scroll_to_bottom();
        assert!(app.chat_follow_tail);
        assert_eq!(app.chat_scroll_row(), 40);
        assert!(!app.chat_scrolled_up());

        // When all content fits, there is no scrollback and paging stays put.
        app.set_chat_metrics(5, 10, 80);
        assert_eq!(app.chat_scroll_row(), 0);
        app.scroll_chat_page(-1);
        assert_eq!(app.chat_scroll_row(), 0);
        assert!(!app.chat_scrolled_up());
    }

    #[test]
    fn chat_scroll_holds_content_when_old_lines_drop_past_the_cap() {
        let mut app = TuiApp::new();
        // Wide inner width, so each short entry occupies exactly one wrapped row.
        app.set_chat_metrics(0, 10, 1000);
        // Fill the chat to the 256-entry cap (new() seeds one banner line).
        while app.chat_lines.len() < 256 {
            let i = app.chat_lines.len();
            app.push_chat_line(&format!("entry-{i:04}"));
        }
        assert_eq!(app.chat_lines.len(), 256);

        // Scroll up so the entry at row 100 sits at the top of the view.
        app.set_chat_metrics(256, 10, 1000);
        app.chat_follow_tail = false;
        app.chat_scroll_offset = 100;
        let top_before = app.chat_lines[100].clone();
        assert!(app.chat_scrolled_up());

        // One more line overflows the cap and drops the front entry (one wrapped row).
        app.push_chat_line("fresh");
        assert_eq!(app.chat_lines.len(), 256);

        // The offset drops by that row, so the same content stays on top: no jump.
        assert_eq!(app.chat_scroll_offset, 99);
        assert_eq!(app.chat_lines[99], top_before);
    }

    #[test]
    fn chat_scroll_keys_move_history_and_hold_position_on_new_output() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let ctx = srx_kernel::PathRedactionContext::default();
        let mut app = TuiApp::new();
        assert_eq!(app.active_pane, TuiPane::ChatPty);
        for i in 0..80 {
            app.push_chat_line(&format!("row-marker-{i:03}"));
        }

        let render_text = |state: &TuiApp| -> String {
            let backend = TestBackend::new(100, 30);
            let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
            terminal
                .draw(|f| crate::render::render_app(f, state))
                .unwrap_or_else(|e| panic!("draw: {e}"));
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<Vec<_>>()
                .join("")
        };

        // The tail follows the newest output and shows no scrollback hint.
        let latest = render_text(&app);
        assert!(latest.contains("row-marker-079"));
        assert!(!latest.contains("more below"));
        assert!(!app.chat_scrolled_up());

        // PageUp scrolls earlier history into view and shows the return hint.
        let act = crate::runtime::handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(act, crate::runtime::TuiLoopAction::Continue);
        let paged = render_text(&app);
        assert!(app.chat_scrolled_up());
        assert!(paged.contains("more below"));
        assert!(!paged.contains("row-marker-079"));

        // Fresh output while scrolled up keeps the read position fixed.
        app.push_chat_line("row-marker-late");
        let held = render_text(&app);
        assert!(app.chat_scrolled_up());
        assert!(held.contains("more below"));
        assert!(!held.contains("row-marker-late"));

        // End returns to the newest line and clears the hint.
        let act = crate::runtime::handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(act, crate::runtime::TuiLoopAction::Continue);
        let back = render_text(&app);
        assert!(!app.chat_scrolled_up());
        assert!(back.contains("row-marker-late"));
        assert!(!back.contains("more below"));
    }

    #[test]
    fn chat_scroll_keys_ignored_when_composer_has_draft() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let ctx = srx_kernel::PathRedactionContext::default();
        let mut app = TuiApp::new();
        for i in 0..80 {
            app.push_chat_line(&format!("row-marker-{i:03}"));
        }
        // Render once so the scroll metrics reflect the chat viewport.
        {
            let backend = TestBackend::new(100, 30);
            let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
            terminal
                .draw(|f| crate::render::render_app(f, &app))
                .unwrap_or_else(|e| panic!("draw: {e}"));
        }
        // A draft in the composer means PageUp must stay a composer key, not scroll.
        app.composer.buffer.push('x');
        let before = app.chat_scroll_row();
        let _ = crate::runtime::handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(app.chat_scroll_row(), before);
        assert!(!app.chat_scrolled_up());
    }

    #[test]
    fn submitting_a_user_line_snaps_chat_to_the_newest_message() {
        let ctx = srx_kernel::PathRedactionContext::default();
        let mut app = TuiApp::new();
        for i in 0..80 {
            app.push_chat_line(&format!("row-marker-{i:03}"));
        }
        // Render once so the chat metrics reflect a real viewport, then scroll up.
        {
            let backend = TestBackend::new(100, 30);
            let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
            terminal
                .draw(|f| crate::render::render_app(f, &app))
                .unwrap_or_else(|e| panic!("draw: {e}"));
        }
        app.chat_scroll_to_top();
        assert!(app.chat_scrolled_up());

        // A submitted user line (no daemon bridge) must return the view to the tail.
        let act =
            crate::runtime::dispatch_submitted_line(&mut app, "hello there", &ctx, None, None);
        assert_eq!(act, crate::runtime::TuiLoopAction::Continue);
        assert!(app.chat_follow_tail);
        assert!(!app.chat_scrolled_up());
        assert_eq!(
            app.chat_lines.last().map(String::as_str),
            Some("> hello there")
        );
    }

    #[test]
    fn host_discovery_snapshot_updates_monotonically_and_formats_two_sections() {
        let mut app = TuiApp::new();
        let make_resp = |epoch: u64, accounts: Vec<srx_proto::ShadowAccountDto>| {
            srx_proto::HostDiscoveryStatusResp {
                discovery_epoch: epoch,
                probe_stage: srx_proto::ProbeStage::FullReady,
                debounced: false,
                retry_after_ms: 0,
                defaults: srx_proto::HostDetectedDefaultsDto {
                    path_entries: vec!["/usr/bin".to_owned(), "/opt/homebrew/bin".to_owned()],
                    git_user_name: Some("Alice".to_owned()),
                    git_user_email: Some("alice@example.com".to_owned()),
                    git_signing_key: None,
                    gpg_format: None,
                    ssh_pub_keys: vec!["id_ed25519.pub".to_owned()],
                    proxy_hints: vec![srx_proto::ProxyHintDto {
                        env_key: "HTTPS_PROXY".to_owned(),
                        redacted_url: "http://proxy.internal:8080".to_owned(),
                        credentials_stripped: true,
                        verdict: srx_proto::PolicyVerdict::Allowed,
                    }],
                },
                accounts,
                diagnostics: srx_proto::HostDiscoveryDiagnostics {
                    discovery_epoch: epoch,
                    ..srx_proto::HostDiscoveryDiagnostics::default()
                },
            }
        };

        assert!(app.apply_host_discovery_snapshot(make_resp(2, Vec::new())));
        assert!(!app.apply_host_discovery_snapshot(make_resp(1, Vec::new())));
        let empty_lines = app.format_host_discovery_summary_lines();
        assert!(
            empty_lines
                .iter()
                .any(|l| l.contains("Shadow Defaults (HostDetected)"))
        );
        assert!(empty_lines.iter().any(|l| l.contains("creds stripped")));
        assert!(
            empty_lines
                .iter()
                .any(|l| l.contains("Detected Accounts (Live Inventory): 0"))
        );
        assert!(empty_lines.iter().any(|l| l.contains("srx auth activate")));

        let acct = srx_proto::ShadowAccountDto {
            account_fp: "fp-claude".to_owned(),
            provider: "anthropic".to_owned(),
            handle_label: "work".to_owned(),
            default_billing_class: "api".to_owned(),
            trust_ring_hint: "personal".to_owned(),
            observed: srx_proto::ObservedState::ActiveLocal,
            verdict: srx_proto::PolicyVerdict::Allowed,
            source_kind: "env".to_owned(),
            usage_source: "none".to_owned(),
        };
        assert!(app.apply_host_discovery_snapshot(make_resp(3, vec![acct])));
        let lines = app.format_host_discovery_summary_lines();
        assert!(lines.iter().any(|l| l.contains("fp-claude | anthropic")));
        assert!(!lines.iter().any(|l| l.contains("Recovery:")));

        assert!(app.apply_host_usage_rollup(srx_proto::HostUsageRollupResp::disabled()));
        let disabled_lines = app.format_host_discovery_summary_lines();
        assert!(
            disabled_lines
                .iter()
                .any(|l| l.contains("allow_session_usage_scan = true"))
        );

        let enabled_rollup = srx_proto::HostUsageRollupResp {
            enabled: true,
            rollup_epoch: 5,
            scan_ms: 2,
            files_tracked: 1,
            bytes_read_total: 256,
            symlink_skips: 0,
            truncated_files: 0,
            providers: vec![srx_proto::OfflineProviderRollupDto {
                provider: "anthropic".to_owned(),
                source_kind: "claude_jsonl".to_owned(),
                accuracy: srx_proto::UsageAccuracy::Estimated,
                files_scanned: 1,
                lines_parsed: 3,
                lines_skipped: 0,
                input_tokens: 120,
                output_tokens: 30,
                cache_read_tokens: 10,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
                request_count: 2,
                today_input_tokens: 60,
                today_output_tokens: 15,
                last_7d_input_tokens: 100,
                last_7d_output_tokens: 25,
                last_30d_input_tokens: 120,
                last_30d_output_tokens: 30,
                last_event_epoch_ms: None,
            }],
            models: vec![srx_proto::OfflineModelUsageDto {
                provider: "github-copilot".to_owned(),
                model: "gpt-4.1\u{001b}[31m".to_owned(),
                input_tokens: 120,
                output_tokens: 30,
                cache_read_tokens: 10,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
                request_count: 2,
                last_event_epoch_ms: None,
            }],
        };
        assert!(app.apply_host_usage_rollup(enabled_rollup.clone()));
        let mut stale = enabled_rollup;
        stale.rollup_epoch = 4;
        assert!(!app.apply_host_usage_rollup(stale));
        let rollup_lines = app.format_host_discovery_summary_lines();
        assert!(
            rollup_lines
                .iter()
                .any(|l| l.contains("Offline Usage Rollups (Estimated): epoch=5 files=1"))
        );
        assert!(
            rollup_lines
                .iter()
                .any(|l| l.contains("anthropic (claude_jsonl)") && l.contains("today=60/15"))
        );
        assert!(rollup_lines.iter().any(|l| l.contains("Top Models (1):")));
        assert!(
            rollup_lines
                .iter()
                .any(|l| { l.contains("github-copilot/gpt-4.1") && !l.contains('\u{001b}') })
        );
    }
}

#[cfg(test)]
mod plan_only_mode_tests {
    use super::*;

    fn read_only(mode: &str) -> bool {
        matches!(
            mode.trim().to_ascii_lowercase().as_str(),
            "plan" | "explore"
        )
    }

    // The mode sent with a prompt must be the strictest of the session mode and the
    // composer cycle mode, and no combination may grant more rights than either one
    // alone (issue #2185).
    #[test]
    fn effective_agent_mode_is_strictest_over_the_full_table() {
        use ComposerCycleMode::{Manual, PairXp, PlanOnly};
        let actives = ["Build", "Fast", "Teamwork", "Plan", "Explore"];
        let composers = [Manual, PairXp, PlanOnly];
        for active in actives {
            for composer in composers {
                let mut app = TuiApp::new();
                app.active_mode = active.to_owned();
                app.composer.mode = composer;
                let eff = app.effective_agent_mode();
                let label = format!("active={active} composer={composer:?} eff={eff}");

                // Read-only exactly when the session mode is read-only or the composer is PlanOnly.
                assert_eq!(
                    read_only(&eff),
                    read_only(active) || composer == PlanOnly,
                    "{label}"
                );
                // A read-only session mode is never widened by any composer mode.
                if read_only(active) {
                    assert!(read_only(&eff), "{label}");
                }
                // PlanOnly always forces read-only.
                if composer == PlanOnly {
                    assert!(read_only(&eff), "{label}");
                }
                // A write session mode with PairXp or Manual passes through unchanged
                // (Manual autonomy is not wired yet).
                if !read_only(active) && composer != PlanOnly {
                    assert_eq!(eff, active, "{label}");
                }
            }
        }
    }

    #[test]
    fn plan_only_blocks_then_pairxp_restores_for_the_next_prompt() {
        let mut app = TuiApp::new();
        app.active_mode = "Build".to_owned();
        app.composer.mode = ComposerCycleMode::PlanOnly;
        assert_eq!(app.effective_agent_mode(), "Plan");
        // Shift+Tab back to a write mode gives write access on the next read.
        app.composer.mode = ComposerCycleMode::PairXp;
        assert_eq!(app.effective_agent_mode(), "Build");
    }
}
