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
                        if next == '\x07' {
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
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{2029}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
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

/// Terminal layout mode (`FF-063`: full 5-pane workspace or compact `srx mini` mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LayoutMode {
    #[default]
    Full,
    Mini,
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
    OpenedIdeWorkbench(IdeOverlayTab),
    ZenModeToggled(bool),
    UsageCmd,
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
}

impl ComposerState {
    /// Handles `Shift+Tab` without ever entering `DarkFactory`.
    pub fn shift_tab(&mut self) {
        self.mode = self.mode.cycle();
        self.pending_esc = false;
    }

    /// Handles `Enter` (`Queue`).
    pub fn submit_queue(&mut self) -> Option<SubmitAction> {
        self.pending_esc = false;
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
}

impl ApprovalModal {
    /// Opens an approval modal with Deny selected by default.
    pub fn new(card: ApprovalCard) -> Self {
        Self {
            card,
            selected_index: 2, // Fail-closed default highlight on Deny.
            chosen: None,
            minimized: false,
            esc_hint_visible: false,
        }
    }

    /// Returns `true` when the approval drawer is expanded and captures input.
    pub fn is_open(&self) -> bool {
        !self.minimized
    }

    /// Toggles minimized state without approving or denying the card (`Alt+A`).
    pub fn toggle_minimize(&mut self) -> bool {
        self.minimized = !self.minimized;
        if self.minimized {
            self.esc_hint_visible = false;
        }
        self.minimized
    }

    /// Records a blocked `Esc` attempt and reveals the micro-hint (`VER-SURF-27`).
    pub fn handle_escape_blocked(&mut self) {
        self.esc_hint_visible = true;
    }

    /// Moves selection forward across the four choices.
    pub fn select_next(&mut self) {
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
}

/// Complete state container for the `srx-tui` application.
pub struct TuiApp {
    pub active_pane: TuiPane,
    pub layout_mode: LayoutMode,
    pub plan_view_mode: PlanViewMode,
    pub leader_hud: LeaderHud,
    pub overlay: TuiOverlay,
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
    pub sessions: Vec<String>,
    pub active_chat_session_id: Option<String>,
    pub chat_lines: Vec<String>,
    pub dag_lines: Vec<String>,
    pub swarm_events: Vec<srx_proto::SwarmPushEvent>,
    pub worker_diag: WorkerDiagState,
    pub last_swarm_event_seq: u64,
    pub diff_review: TuiDiffReview,
    pub mcp_app: Option<McpAppManifest>,
    pub composer: ComposerState,
    pub approval_modal: Option<ApprovalModal>,
    pub report_modal: Option<ReportComposerModal>,
    pub proposal_review: Option<srx_kit::PlanProposalReviewModel>,
    pub context_overlay: ContextAuditOverlay,
    pub sparkline: Option<ResourceSparkline>,
    pub theme: ResolvedTheme,
    pub os_prefers_dark: bool,
    pub output_cap: OutputCapability,
    pub icon_mode: IconMode,
    pub font_profile: ResolvedFontProfile,
    pub usage: Option<srx_proto::UsageSummaryResp>,
    pub airgap_view: srx_kit::AirgapSurfaceView,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    pub mesh_banner: srx_kit::MeshBannerState,
    pub threads: Vec<srx_proto::ThreadRecord>,
    pub active_thread_id: Option<String>,
    pub pending_device_approvals: usize,
    pub settings_model: srx_kit::WorkspaceSettingsModel,
    pub morph_slider: srx_kit::MorphSliderState,
    pub editor: crate::editor::TuiEditorState,
    pub esc_timeout_ms: u64,
    pub kkp_enabled: bool,
    pub zed_delta: crate::zed::TuiZedDeltaState,
    secrets: LinearSecretMatcher,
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
        Self {
            active_pane: TuiPane::ChatPty,
            layout_mode: LayoutMode::Full,
            plan_view_mode: PlanViewMode::DagTree,
            leader_hud: LeaderHud::default(),
            overlay: TuiOverlay::None,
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
            sessions: vec!["session-main (PairXp)".to_owned()],
            active_chat_session_id: None,
            chat_lines: vec!["Sharbh ready. Press Tab to switch panes.".to_owned()],
            dag_lines: vec!["[done] 0A  [done] 0B  [active] 0C".to_owned()],
            swarm_events: Vec::new(),
            worker_diag: WorkerDiagState::default(),
            last_swarm_event_seq: 0,
            diff_review: TuiDiffReview::default(),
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
            os_prefers_dark: true,
            output_cap: OutputCapability::TrueColor,
            icon_mode: IconMode::BmpUnicode,
            font_profile: ResolvedFontProfile::default(),
            usage: None,
            airgap_view: srx_kit::AirgapSurfaceView::default(),
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            threads: Vec::new(),
            active_thread_id: None,
            pending_device_approvals: 0,
            settings_model: srx_kit::WorkspaceSettingsModel::default(),
            morph_slider: srx_kit::MorphSliderState {
                active_profile: srx_proto::FidelityProfile::Terminal,
                ..srx_kit::MorphSliderState::default()
            },
            editor: crate::editor::TuiEditorState::new_scratch(),
            esc_timeout_ms: crate::editor::DEFAULT_ESC_TIMEOUT_MS,
            kkp_enabled: false,
            zed_delta: crate::zed::TuiZedDeltaState::default(),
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
                (true, 100, None, srx_proto::FidelityProfile::Terminal)
            }
            srx_kit::SurfaceProfilePref::Fixed(profile) => {
                let pct = match profile {
                    srx_proto::FidelityProfile::Terminal => 0,
                    srx_proto::FidelityProfile::Embedded => 15,
                    srx_proto::FidelityProfile::Flat => 25,
                    srx_proto::FidelityProfile::Balanced => 60,
                    srx_proto::FidelityProfile::Full => 100,
                };
                (false, pct, Some(profile), profile)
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
    }

    /// Sets the TUI Morph Slider stop (`auto`, `f0`..`f4`, or canonical profile name).
    pub fn set_morph_level(&mut self, raw: &str) -> Result<&'static str, String> {
        let key = raw.trim().to_ascii_lowercase();
        let (auto, level_pct, preferred, active, label) = match key.as_str() {
            "auto" => (
                true,
                100,
                None,
                srx_proto::FidelityProfile::Terminal,
                "auto",
            ),
            "f0" | "terminal" => (
                false,
                0,
                Some(srx_proto::FidelityProfile::Terminal),
                srx_proto::FidelityProfile::Terminal,
                "terminal",
            ),
            "f1" | "embedded" => (
                false,
                15,
                Some(srx_proto::FidelityProfile::Embedded),
                srx_proto::FidelityProfile::Embedded,
                "embedded",
            ),
            "f2" | "flat" => (
                false,
                25,
                Some(srx_proto::FidelityProfile::Flat),
                srx_proto::FidelityProfile::Flat,
                "flat",
            ),
            "f3" | "balanced" => (
                false,
                60,
                Some(srx_proto::FidelityProfile::Balanced),
                srx_proto::FidelityProfile::Balanced,
                "balanced",
            ),
            "f4" | "full" => (
                false,
                100,
                Some(srx_proto::FidelityProfile::Full),
                srx_proto::FidelityProfile::Full,
                "full",
            ),
            other => {
                return Err(format!(
                    "unknown morph level '{other}' (expected auto, f0..f4, terminal, embedded, flat, balanced, full)"
                ));
            }
        };
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct;
        self.morph_slider.preferred_profile = preferred;
        self.morph_slider.active_profile = active;
        self.push_chat_line(&format!("[morph] level set to {label}."));
        Ok(label)
    }

    /// Steps the TUI Morph Slider across `[Auto, F0, F1, F2, F3, F4]`.
    pub fn step_morph_slider(&mut self, delta: i8) -> &'static str {
        const STOPS: [&str; 6] = ["auto", "f0", "f1", "f2", "f3", "f4"];
        let cur: i8 = if self.morph_slider.auto {
            0
        } else {
            match self.morph_slider.preferred_profile {
                Some(srx_proto::FidelityProfile::Terminal) => 1,
                Some(srx_proto::FidelityProfile::Embedded) => 2,
                Some(srx_proto::FidelityProfile::Flat) => 3,
                Some(srx_proto::FidelityProfile::Balanced) => 4,
                Some(srx_proto::FidelityProfile::Full) => 5,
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
                Some(srx_proto::FidelityProfile::Terminal) => 1,
                Some(srx_proto::FidelityProfile::Embedded) => 2,
                Some(srx_proto::FidelityProfile::Flat) => 3,
                Some(srx_proto::FidelityProfile::Balanced) => 4,
                Some(srx_proto::FidelityProfile::Full) => 5,
                None => 0,
            }
        };
        let labels = ["Auto", "F0", "F1", "F2", "F3", "F4"];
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
        }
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

    /// Updates the active theme from a slug and optional explicit CVD-safe override.
    pub fn set_theme(&mut self, slug: &str, cvd_safe: Option<bool>) {
        self.theme = ThemeResolver::resolve(ResolveInput {
            auto_hc: true,
            cli_theme: Some(slug),
            os_prefers_dark: Some(self.os_prefers_dark),
            explicit_cvd_safe: cvd_safe,
            ..ResolveInput::default()
        });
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
    }

    /// Selects the initial [`LayoutMode`] (`Full` or `Mini`).
    pub fn with_layout_mode(mut self, mode: LayoutMode) -> Self {
        self.layout_mode = mode;
        self
    }

    /// Toggles between [`LayoutMode::Full`] and [`LayoutMode::Mini`].
    pub fn toggle_layout_mode(&mut self) -> LayoutMode {
        self.layout_mode = match self.layout_mode {
            LayoutMode::Full => LayoutMode::Mini,
            LayoutMode::Mini => LayoutMode::Full,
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
            (LeaderGroup::Ui, 't') => {
                self.cancel_leader();
                let next_slug = self.theme.selection.id.counterpart().slug();
                self.set_theme(next_slug, None);
                SlashCommandResult::ThemeChanged(next_slug.to_owned())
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
            "/theme" if !rest.is_empty() => {
                self.set_theme(rest, None);
                SlashCommandResult::ThemeChanged(self.theme.selection.id.slug().to_owned())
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
                const MAX_EXTRA_DIRS: usize = 32;
                let bad_dir = rest.len() > 1_024
                    || std::path::Path::new(rest)
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    || rest.chars().any(|c| {
                        c.is_control()
                            || is_bidi_control(c)
                            || matches!(
                                c,
                                '\u{00AD}'
                                    | '\u{061C}'
                                    | '\u{200B}'..='\u{200F}'
                                    | '\u{2028}'..='\u{2029}'
                                    | '\u{2060}'..='\u{2064}'
                                    | '\u{FEFF}'
                                    | '\u{E0000}'..='\u{E007F}'
                            )
                    });
                if bad_dir {
                    self.push_chat_line(
                        "[workspace] Rejected unsafe directory path (traversal or control/BiDi chars).",
                    );
                    return SlashCommandResult::None;
                }
                if !self.extra_dirs.iter().any(|d| d == rest) {
                    if self.extra_dirs.len() >= MAX_EXTRA_DIRS {
                        self.push_chat_line("[workspace] Extra directory cap (32) reached.");
                        return SlashCommandResult::None;
                    }
                    self.extra_dirs.push(rest.to_owned());
                }
                self.push_chat_line(&format!("[workspace] Added directory: {rest}"));
                SlashCommandResult::AddedDir(rest.to_owned())
            }
            "/schedule" => SlashCommandResult::ScheduleCmd(rest.to_owned()),
            "/fork" => SlashCommandResult::ForkCmd(rest.to_owned()),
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
                self.overlay = TuiOverlay::IdeWorkbench(IdeOverlayTab::Tasks);
                SlashCommandResult::OpenedIdeWorkbench(IdeOverlayTab::Tasks)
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
            "/usage" => SlashCommandResult::UsageCmd,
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
                SlashCommandResult::DeltaCmd(msg)
            }
            "/clear" | "/new" => {
                self.chat_lines.clear();
                self.push_chat_line("[session] Started fresh conversation.");
                SlashCommandResult::ClearedTranscript
            }
            "/help" => {
                self.push_chat_line(
                    "Commands: /plan /fast /goal /compact /btw /diff /agents /swarm /thread /model /handoff /checkpoint /checkpoints /queue /revert /commit /push /pr /connect /schedule /fork /learn /grill-me /add-dir /usage /config /plugin /marketplace /browser /clear /exit",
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

    fn scrub_single_line(&self, input: &str) -> String {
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
}

#[cfg(test)]
mod app_hardening_tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_c1_sequences_and_invisible_tags() {
        let s =
            sanitize_terminal_text("ok\u{009B}31mred\u{009D}0;evil\u{009C}\u{200B}\u{E0001}end");
        assert_eq!(s, "okredend");
    }

    #[test]
    fn add_dir_rejects_traversal_and_invisible_chars() {
        let mut app = TuiApp::new();
        let ctx = srx_kernel::PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/add-dir ../secret", ctx.clone()),
            SlashCommandResult::None
        );
        assert_eq!(
            app.handle_slash_command("/add-dir safe\u{E0001}dir", ctx.clone()),
            SlashCommandResult::None
        );
        assert!(app.extra_dirs.is_empty());
        assert_eq!(
            app.handle_slash_command("/add-dir ./docs", ctx),
            SlashCommandResult::AddedDir("./docs".to_owned())
        );
        assert_eq!(app.extra_dirs, vec!["./docs".to_owned()]);
    }
}
