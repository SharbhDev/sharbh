//! State model for the 5-pane `srx-tui` surface, approval modal, composer, and undo toast.

use crate::report::ReportComposerModal;
use serde::{Deserialize, Serialize};
use srx_icons::theme::{OutputCapability, ResolveInput, ResolvedTheme, ThemeResolver};
use srx_icons::{DefaultIconRegistry, IconMode, IconRegistry, SHARBH_PUA_END, SHARBH_PUA_START};
use srx_kernel::PathRedactionContext;
use srx_kit::ResolvedFontProfile;
use srx_mcp::McpAppManifest;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{ApprovalCard, ContentDigest, ReportKind};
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
                        if next == '\u{009C}' {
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

/// Active rendering mode inside `TuiPane::DagPlan` (`FF-129`, toggled with `F6` / `SPC p`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PlanViewMode {
    #[default]
    DagTree,
    Kanban,
}

/// Active mnemonic group in the `<leader>` (`SPC` / `Ctrl+K`) HUD (`FF-064`).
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
    None,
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

    /// Inserts pasted text without ever opening the `/` slash popup.
    pub fn insert_pasted_text(&mut self, text: &str, max_bytes: usize) {
        self.pending_esc = false;
        self.slash_popup_open = false;
        for c in text.chars() {
            if self.buffer.len().saturating_add(c.len_utf8()) > max_bytes {
                break;
            }
            self.buffer.push(c);
        }
    }

    /// Removes one trailing character and closes the slash popup if buffer empties or leaves `/`.
    pub fn backspace(&mut self) {
        self.pending_esc = false;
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
    pub selected_index: usize,
    pub chosen: Option<ApprovalDecisionOption>,
    pub minimized: bool,
    pub esc_hint_visible: bool,
    pub dwell_hint_visible: bool,
    opened_at: std::time::Instant,
}

impl ApprovalModal {
    /// Minimum dwell time (ms) before a non-reversible Allow choice can be confirmed.
    pub const NON_REVERSIBLE_DWELL_MS: u64 = 500;

    /// Opens an approval modal with Deny selected by default.
    pub fn new(card: ApprovalCard) -> Self {
        Self {
            card,
            selected_index: 2, // Fail-closed default highlight on Deny.
            chosen: None,
            minimized: false,
            esc_hint_visible: false,
            dwell_hint_visible: false,
            opened_at: std::time::Instant::now(),
        }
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
    EvalGate,
    Identity,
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
    pub pending_question: Option<crate::antigravity::PendingQuestionState>,
    pub last_learn_draft: Option<srx_proto::LearnDraftResp>,
    pub sessions: Vec<String>,
    pub active_chat_session_id: Option<String>,
    pub chat_lines: Vec<String>,
    pub dag_lines: Vec<String>,
    pub swarm_events: Vec<srx_proto::SwarmPushEvent>,
    pub worker_diag: WorkerDiagState,
    pub last_swarm_event_seq: u64,
    pub diff_review: TuiDiffReview,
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
    pub os_prefers_dark: bool,
    pub output_cap: OutputCapability,
    pub icon_mode: IconMode,
    pub font_profile: ResolvedFontProfile,
    pub usage: Option<srx_proto::UsageSummaryResp>,
    pub airgap_view: srx_kit::AirgapSurfaceView,
    pub proximity_view: srx_kit::ProximitySurfaceView,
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
    pub media_preview: Option<MediaPreviewSummary>,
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
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&canon_file)
            .map_err(|_| "failed to open media file safely".to_owned())?
    };
    #[cfg(not(unix))]
    let file =
        std::fs::File::open(&canon_file).map_err(|_| "failed to open media file".to_owned())?;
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
        let theme = ThemeResolver::resolve(ResolveInput {
            auto_hc: true,
            cli_theme: Some("dark"),
            os_prefers_dark: Some(true),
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
            pending_question: None,
            last_learn_draft: None,
            sessions: vec!["session-main (PairXp)".to_owned()],
            active_chat_session_id: None,
            chat_lines: vec!["Sharbh ready. Press Tab to switch panes.".to_owned()],
            dag_lines: vec!["[done] 0A  [done] 0B  [active] 0C".to_owned()],
            swarm_events: Vec::new(),
            worker_diag: WorkerDiagState::default(),
            last_swarm_event_seq: 0,
            diff_review: TuiDiffReview::default(),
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
            os_prefers_dark: true,
            output_cap: OutputCapability::TrueColor,
            icon_mode: IconMode::BmpUnicode,
            font_profile: ResolvedFontProfile::default(),
            usage: None,
            airgap_view: srx_kit::AirgapSurfaceView::default(),
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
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
            media_preview: None,
            secrets: LinearSecretMatcher::new(),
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

    /// Updates the displayed proximity view while enforcing `AirgapLocal` precedence.
    pub fn set_proximity_view(&mut self, view: srx_kit::ProximitySurfaceView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.proximity_view = srx_kit::ProximitySurfaceView::for_airgap_override();
        } else {
            self.proximity_view = view;
        }
    }

    /// Returns a sanitized single-line disclosure while proximity radio is active outside `AirgapLocal`.
    pub fn proximity_disclosure_line(&self) -> Option<String> {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
            || !self.proximity_view.radio_active
        {
            return None;
        }
        let base = format!(
            "{} | {} | TTL: {}s | Fallback: {}",
            self.proximity_view.hostname_exposure_warning,
            self.proximity_view.controller_power_disclosure,
            self.proximity_view.ttl_remaining_secs,
            self.proximity_view.oversize_fallback_hint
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

    /// Toggles `TuiPane::DagPlan` between DAG tree and 4-column Kanban (`F6` / `SPC p`, `FF-129`).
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
        if let Ok(Some(env)) = srx_kit::parse_swarm_slash_command(trimmed, None) {
            return SlashCommandResult::SwarmDispatch(env);
        }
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
            "/theme" if !rest.is_empty() => {
                self.set_theme(rest, None);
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
            "/add-dir" if !rest.is_empty() => {
                if !self.extra_dirs.iter().any(|d| d == rest) {
                    self.extra_dirs.push(rest.to_owned());
                }
                self.push_chat_line(&format!("[workspace] Added directory: {rest}"));
                SlashCommandResult::AddedDir(rest.to_owned())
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
                    "clear" => {
                        self.editor.clear_bookmarks();
                        "[editor] bookmarks cleared".to_owned()
                    }
                    _ => "[editor] usage: /bookmark [toggle|next|prev|clear]".to_owned(),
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
                        "[editor] keymap=cua".to_owned()
                    }
                    "sublime" => {
                        self.editor.keymap_preset = srx_kit::KeymapPreset::Sublime;
                        "[editor] keymap=sublime".to_owned()
                    }
                    "" => format!("[editor] keymap={:?}", self.editor.keymap_preset),
                    _ => "[editor] usage: /keymap [cua|sublime]".to_owned(),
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
            "/clear" | "/new" => {
                self.chat_lines.clear();
                self.push_chat_line("[session] Started fresh conversation.");
                SlashCommandResult::ClearedTranscript
            }
            "/help" => {
                self.push_chat_line(
                    "Commands: /plan /fast /goal /compact /btw /diff /agents /tools /swarm /thread /model /handoff /checkpoint /checkpoints /queue /revert /commit /push /pr /connect /schedule /fork /learn /grill-me /add-dir /usage /quota /accounts /config /plugin /marketplace /browser /media /clear /exit",
                );
                SlashCommandResult::ShowHelp
            }
            "/exit" | "/quit" => SlashCommandResult::RequestedExit,
            _ => SlashCommandResult::None,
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
        const MAX_CHAT_LINES: usize = 256;
        let clean = self.scrub_single_line(line);
        self.chat_lines.push(clean);
        if self.chat_lines.len() > MAX_CHAT_LINES {
            let overflow = self.chat_lines.len() - MAX_CHAT_LINES;
            self.chat_lines.drain(0..overflow);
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
    (srx_kit::UiDensity::Normal, srx_kit::DensitySource::Default)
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
}
