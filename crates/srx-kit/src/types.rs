//! Headless UI errors, pane IDs, diff review, context audit, sparklines, and surface selection.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_icons::ColorToken;
use srx_proto::{ChangeId, ContentDigest};
use thiserror::Error;

/// Default undo toast lifetime after batch `Reject All` (`U-01`).
pub const DEFAULT_UNDO_TOAST_TTL_MS: u64 = 10_000;
/// Maximum persisted `ui-state.v1.json` size (`1 MiB`).
pub const MAX_UI_STATE_BYTES: usize = 1024 * 1024;
/// Maximum byte length accepted for one swarm slash command line.
pub const MAX_SLASH_COMMAND_BYTES: usize = 4_096;
/// Maximum `--max-rounds` accepted for swarm slash commands.
pub const MAX_SLASH_ROUNDS: u32 = 1_000;
/// Maximum entries kept in [`NavHistory`].
pub const MAX_NAV_HISTORY_ENTRIES: usize = 256;
/// Minimum WCAG contrast percentage (`450` = `4.5:1`) for inline Mermaid themes (`U-09`).
pub const MIN_MERMAID_CONTRAST_PCT: u16 = 450;
/// Unified maximum diff payload bytes across desktop, TUI, and daemon consumers (`2 MiB`).
pub const UNIFIED_MAX_DIFF_BYTES: usize = 2 * 1024 * 1024;
/// Maximum parsed diff hunks retained inside one interactive review projection.
pub const MAX_PARSED_HUNKS: usize = 512;

/// Cardinal D-pad direction for overlay and TV kiosk navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DpadDir {
    Up,
    Down,
    Left,
    Right,
}

/// Typed error shared across UI, widget host, design preview, and mobile bridge traits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SurfaceError {
    #[error("render budget exceeded for pane {pane_id}: {reason}")]
    RenderBudgetExceeded { pane_id: u64, reason: String },
    #[error("widget URI scheme rejected: {uri}")]
    InvalidWidgetUri { uri: String },
    #[error("widget message exceeds cap: {bytes} > {cap}")]
    WidgetFrameTooLarge { bytes: usize, cap: usize },
    #[error("widget rate limit exceeded for mount {mount_id}")]
    WidgetRateLimited { mount_id: u64 },
    #[error("preview host blocked by policy: {url}")]
    PreviewHostBlocked { url: String },
    #[error("pairing ticket invalid or expired")]
    PairingTicketInvalid,
    #[error("biometric assertion denied by policy")]
    BiometricDenied,
    #[error("TV kiosk role denies mutation")]
    TvKioskReadOnly,
    #[error("mobile approval card lacks blast-radius context")]
    BlastRadiusMissing,
    #[error("offline approval requires a live nonce")]
    OfflineApprovalRequiresLiveNonce,
    #[error("secret detected in telemetry capture")]
    SecretBlocked,
    #[error("plan DAG exceeded cap: {detail}")]
    PlanCapExceeded { detail: String },
    #[error("transport or platform error: {0}")]
    Platform(String),
}

/// Stable identifier for one pane inside the morphing workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PaneId(pub u64);

/// Top-level morphing workspace mode (`ThreadFirst <-> IdeFull`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WorkspaceMode {
    #[default]
    ThreadFirst,
    IdeFull,
}

/// Canonical pane kinds across Sharbh surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PaneKind {
    Editor,
    Terminal,
    TaskDag,
    DiffReview,
    ThreadTimeline,
    LiveInbox,
    SubagentTree,
    DocsOutline,
    KanbanBoard,
    VoiceConsole,
    DesignPreview,
    McpWidget,
    CollabRoom,
}

/// Machine-local UI geometry persisted at `$XDG_STATE_HOME/srx/ui-state.v1.json` (`<= 1 MiB`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiStateStore {
    pub schema_ver: u16,
    pub repo_root_hash: [u8; 32],
    pub mode: WorkspaceMode,
    pub left_rail_open: bool,
    pub split_ratios: Vec<f32>,
}

impl Default for UiStateStore {
    fn default() -> Self {
        Self {
            schema_ver: 1,
            repo_root_hash: [0u8; 32],
            mode: WorkspaceMode::ThreadFirst,
            left_rail_open: true,
            split_ratios: vec![0.24, 0.52, 0.24],
        }
    }
}

impl UiStateStore {
    /// Validates persisted UI geometry invariants before encoding or after decoding.
    pub fn validate(&self) -> Result<(), SurfaceError> {
        if self.schema_ver != 1 {
            return Err(SurfaceError::Platform(format!(
                "unsupported ui-state schema_ver {}",
                self.schema_ver
            )));
        }
        if self.split_ratios.len() > 32 {
            return Err(SurfaceError::Platform(
                "ui-state split_ratios exceeds 32 entries".to_owned(),
            ));
        }
        if self
            .split_ratios
            .iter()
            .any(|r| !r.is_finite() || *r <= 0.0 || *r > 1.0)
        {
            return Err(SurfaceError::Platform(
                "ui-state split_ratios must be finite in (0.0, 1.0]".to_owned(),
            ));
        }
        Ok(())
    }

    /// Parses JSON bytes safely, enforcing the `1 MiB` size ceiling and schema version `1`.
    pub fn decode_bounded(bytes: &[u8]) -> Result<Self, SurfaceError> {
        if bytes.len() > MAX_UI_STATE_BYTES {
            return Err(SurfaceError::Platform(
                "ui-state exceeds 1 MiB cap".to_owned(),
            ));
        }
        let state: Self =
            serde_json::from_slice(bytes).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        state.validate()?;
        Ok(state)
    }

    /// Encodes JSON bytes safely within the `1 MiB` ceiling.
    pub fn encode_bounded(&self) -> Result<Vec<u8>, SurfaceError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if bytes.len() > MAX_UI_STATE_BYTES {
            return Err(SurfaceError::Platform(
                "ui-state exceeds 1 MiB cap".to_owned(),
            ));
        }
        Ok(bytes)
    }
}

/// Thread card discriminator rendered inside `ThreadTimeline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadCardKind {
    Prompt,
    ToolCall,
    CommandBlock,
    DiffSummary,
    Approval,
    Handoff,
}

/// `@mention` target kinds inside the composer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MentionKind {
    File,
    Symbol,
    Worktree,
    Rule,
    UrlUntrusted,
    Terminal,
    McpServer,
    Conversation,
}

/// Composer autonomy cycle modes (`Shift+Tab` never enters `DarkFactory`, `VER-SURF-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComposerCycleMode {
    Manual,
    #[default]
    PairXp,
    PlanOnly,
}

impl ComposerCycleMode {
    /// Advances strictly across `Manual`, `PairXp`, and `PlanOnly`.
    pub fn next(self) -> Self {
        match self {
            Self::Manual => Self::PairXp,
            Self::PairXp => Self::PlanOnly,
            Self::PlanOnly => Self::Manual,
        }
    }
}

/// Four-choice approval card decision option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecisionOption {
    AllowOnce,
    AllowScopedSession,
    Deny,
    AskQuestion,
}

/// Scoped session grant emitted when `AllowScopedSession` is chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowScopedSession {
    pub rule_id: String,
    pub scope_prefix: String,
    pub expires_ns: i64,
}

/// Collapsible `OSC 133` command block card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBlockCard {
    pub block_id: u64,
    pub cmd: String,
    pub exit_code: i32,
    pub collapsed: bool,
}

/// One review finding stop inside a walkthrough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewFindingCard {
    pub finding_id: [u8; 16],
    pub path: String,
    pub line: u32,
    pub summary: String,
    pub deterministic: bool,
}

/// Guided diff review walkthrough state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewWalkthroughModel {
    pub stops: Vec<ReviewFindingCard>,
    pub active_stop: usize,
    pub narration_only: bool,
}

/// Pinned element annotation from `srx-design` preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewPinAnnotation {
    pub pin_id: u32,
    pub selector: String,
    pub x_px: i32,
    pub y_px: i32,
    pub comment: String,
}

/// CSS token scrubber control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssTokenControl {
    pub token_name: String,
    pub css_var: String,
    pub value: String,
}

/// Bounded 5-way navigation history (`back`/`forward`, `VER-SURF-39`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NavHistory {
    pub entries: Vec<String>,
    pub cursor: usize,
}

impl NavHistory {
    /// Pushes a new location, truncating forward entries after `cursor` and capping history size.
    pub fn push(&mut self, location: impl Into<String>) {
        if !self.entries.is_empty() {
            let keep = self.cursor.min(self.entries.len() - 1).saturating_add(1);
            self.entries.truncate(keep);
        }
        self.entries.push(location.into());
        if self.entries.len() > MAX_NAV_HISTORY_ENTRIES {
            let excess = self.entries.len() - MAX_NAV_HISTORY_ENTRIES;
            self.entries.drain(..excess);
        }
        self.cursor = self.entries.len().saturating_sub(1);
    }

    /// Moves backward one entry when possible.
    pub fn back(&mut self) -> Option<&str> {
        if self.entries.is_empty() || self.cursor == 0 {
            return None;
        }
        let clamped = self.cursor.min(self.entries.len() - 1);
        self.cursor = clamped.saturating_sub(1);
        self.entries.get(self.cursor).map(String::as_str)
    }

    /// Moves forward one entry when possible.
    pub fn forward(&mut self) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }
        let last = self.entries.len() - 1;
        if self.cursor >= last {
            self.cursor = last;
            return None;
        }
        self.cursor = self.cursor.saturating_add(1);
        self.entries.get(self.cursor).map(String::as_str)
    }
}

/// Diff scope filter for review panes (`U-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffScopeMode {
    #[default]
    LastTurnOnly,
    CumulativeUnreviewed,
}

/// Non-destructive undo toast emitted after batch `Reject All` (`U-01`, `INV-SURF-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoToast {
    pub toast_id: [u8; 16],
    pub ttl_ms: u64,
    pub checkpoint_ref: ContentDigest,
    pub paused: bool,
    pub remaining_ms: u64,
}

/// One pending diff hunk tracked by [`HeadlessDiffReview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewHunkEntry {
    pub path: String,
    pub text: String,
    pub is_human_edit: bool,
    pub change_id: ChangeId,
}

/// Semantic review priority tier for one diff hunk (`Track B P1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiffHunkRisk {
    High,
    Normal,
    Boilerplate,
}

impl DiffHunkRisk {
    /// Short uppercase display label for review headers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Normal => "STD",
            Self::Boilerplate => "AUTO-FOLD",
        }
    }
}

/// Classifies a diff hunk into `High`, `Normal`, or `Boilerplate` for risk-first review.
#[must_use]
pub fn classify_hunk_risk(path: &str, text: &str) -> DiffHunkRisk {
    let lower = path.to_ascii_lowercase();
    let is_boilerplate = lower.ends_with("cargo.lock")
        || lower.ends_with("package-lock.json")
        || lower.ends_with("pnpm-lock.yaml")
        || lower.ends_with("yarn.lock")
        || lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".snap")
        || lower.contains("/generated/")
        || lower.starts_with("generated/")
        || lower.contains("/dist/")
        || lower.starts_with("dist/");
    if is_boilerplate {
        return DiffHunkRisk::Boilerplate;
    }
    let high_path = lower.ends_with(".cedar")
        || lower.contains("security")
        || lower.contains("policy")
        || lower.contains("auth")
        || lower.contains("crypto")
        || lower.contains("sandbox")
        || lower.contains(".github/workflows/")
        || lower.ends_with("cargo.toml")
        || lower.ends_with("deny.toml")
        || lower.ends_with("containerfile")
        || lower.ends_with("dockerfile");
    let high_text = text.contains("unsafe ")
        || text.contains("unsafe{")
        || text.contains("BypassSandbox")
        || text.contains("0.0.0.0")
        || text.contains("permit(")
        || text.contains("forbid(");
    if high_path || high_text {
        DiffHunkRisk::High
    } else {
        DiffHunkRisk::Normal
    }
}

/// Formats a compact ambient token, USD spend, and circuit-breaker status badge.
///
/// Returns `(label, alert)` where `alert` is `true` when spend reaches `>= 80%`
/// of `task_usd_cap_micros` or `breaker_state` is not `"closed"` / `"ok"`.
#[must_use]
pub fn format_ambient_usage_badge(
    prompt_tokens: u64,
    completion_tokens: u64,
    total_usd_micros: u64,
    task_usd_cap_micros: u64,
    breaker_state: &str,
) -> (String, bool) {
    let total_tok = prompt_tokens.saturating_add(completion_tokens);
    let tok_str = if total_tok >= 1_000_000 {
        format!(
            "{}.{}M tok",
            total_tok / 1_000_000,
            (total_tok % 1_000_000) / 100_000
        )
    } else if total_tok >= 1_000 {
        format!("{}.{}k tok", total_tok / 1_000, (total_tok % 1_000) / 100)
    } else {
        format!("{total_tok} tok")
    };
    let spend_cents = total_usd_micros / 10_000;
    let spend_str = format!("${}.{:02}", spend_cents / 100, spend_cents % 100);
    let budget_part = if task_usd_cap_micros > 0 {
        let cap_cents = task_usd_cap_micros / 10_000;
        format!("{spend_str}/${}.{:02}", cap_cents / 100, cap_cents % 100)
    } else {
        spend_str
    };
    let near_cap = task_usd_cap_micros > 0
        && u128::from(total_usd_micros) * 100 >= u128::from(task_usd_cap_micros) * 80;
    let stripped_breaker = crate::secret_compat::strip_unsafe_before_redact(breaker_state);
    let clean_breaker: String = stripped_breaker
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let breaker_trim: String = clean_breaker.trim().chars().take(32).collect();
    let breaker_ok = breaker_trim.is_empty()
        || breaker_trim.eq_ignore_ascii_case("closed")
        || breaker_trim.eq_ignore_ascii_case("ok")
        || breaker_trim.eq_ignore_ascii_case("normal");
    let alert = near_cap || !breaker_ok;
    let label = if !breaker_ok {
        format!(
            "{tok_str} · {budget_part} [{}]",
            breaker_trim.to_ascii_uppercase()
        )
    } else {
        format!("{tok_str} · {budget_part}")
    };
    (label, alert)
}

/// Review pane controller managing turn scope and undo recovery (`U-01`).
pub trait DiffReviewController: Send + Sync {
    fn set_scope(&mut self, mode: DiffScopeMode);
    fn reject_all(&mut self) -> Result<UndoToast, SurfaceError>;
    fn restore_toast(&mut self, toast_id: [u8; 16]) -> Result<(), SurfaceError>;
}

/// Headless diff review controller protecting manual human edits (`INV-SURF-17`).
#[derive(Debug, Default)]
pub struct HeadlessDiffReview {
    pub scope: DiffScopeMode,
    pub hunks: Vec<ReviewHunkEntry>,
    pub active_toast: Option<UndoToast>,
    saved_agent_hunks: Vec<ReviewHunkEntry>,
    toast_seq: u64,
}

impl HeadlessDiffReview {
    /// Pauses or resumes the active `UndoToast` countdown on hover, focus, or `AccessKit`.
    pub fn set_toast_paused(&mut self, paused: bool) {
        if let Some(toast) = &mut self.active_toast {
            toast.paused = paused;
        }
    }

    /// Advances the active toast clock and clears expired banners when not paused.
    pub fn tick_toast_ms(&mut self, elapsed_ms: u64) {
        let should_clear = match &mut self.active_toast {
            Some(toast) if !toast.paused => {
                toast.remaining_ms = toast.remaining_ms.saturating_sub(elapsed_ms);
                toast.remaining_ms == 0
            }
            _ => false,
        };
        if should_clear {
            self.active_toast = None;
        }
    }

    /// Returns `(hunk_index, risk)` pairs stably sorted `High` -> `Normal` -> `Boilerplate`.
    #[must_use]
    pub fn prioritized_hunk_indices(&self) -> Vec<(usize, DiffHunkRisk)> {
        let mut out: Vec<(usize, DiffHunkRisk)> = self
            .hunks
            .iter()
            .enumerate()
            .map(|(idx, h)| (idx, classify_hunk_risk(&h.path, &h.text)))
            .collect();
        out.sort_by_key(|&(_, risk)| risk);
        out
    }

    /// Counts hunks classified as [`DiffHunkRisk::High`].
    #[must_use]
    pub fn high_risk_count(&self) -> usize {
        self.hunks
            .iter()
            .filter(|h| classify_hunk_risk(&h.path, &h.text) == DiffHunkRisk::High)
            .count()
    }

    /// Counts hunks classified as [`DiffHunkRisk::Boilerplate`].
    #[must_use]
    pub fn boilerplate_count(&self) -> usize {
        self.hunks
            .iter()
            .filter(|h| classify_hunk_risk(&h.path, &h.text) == DiffHunkRisk::Boilerplate)
            .count()
    }
}

/// Visual position of a flattened row within its owning diff hunk card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowPosition {
    Single,
    First,
    Middle,
    Last,
}

/// Returns the standardized cross-surface risk label for a hunk or folded banner.
#[must_use]
pub const fn standardized_risk_label(risk: DiffHunkRisk, folded: bool) -> &'static str {
    match (risk, folded) {
        (DiffHunkRisk::High, _) => "High Risk",
        (DiffHunkRisk::Normal, _) => "Standard",
        (DiffHunkRisk::Boilerplate, true) => "Boilerplate (folded)",
        (DiffHunkRisk::Boilerplate, false) => "Boilerplate",
    }
}

/// Payload variant for one flattened viewport row in [`VirtualDiffProjection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualDiffRowKind {
    HunkHeader {
        hunk_index: usize,
        path: String,
        risk: DiffHunkRisk,
        line_count: usize,
        change_id: ChangeId,
        is_human_edit: bool,
    },
    FoldedBanner {
        hunk_index: usize,
        path: String,
        line_count: usize,
        change_id: ChangeId,
    },
    DiffLine {
        hunk_index: usize,
        line_index: usize,
        text: String,
    },
}

/// One uniform-height row returned by [`VirtualDiffProjection::row_at`] or [`VirtualDiffProjection::slice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDiffRow {
    pub row_index: usize,
    pub position: RowPosition,
    pub kind: VirtualDiffRowKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProjectedHunkMeta {
    hunk_index: usize,
    risk: DiffHunkRisk,
    line_count: usize,
    folded: bool,
}

/// Pure-data `O(log H + viewport_rows)` projection over [`HeadlessDiffReview`].
///
/// Flattens risk-sorted hunks into uniform virtual rows and skips line splitting for collapsed
/// `Boilerplate` hunks until expanded.
#[derive(Debug, Clone)]
pub struct VirtualDiffProjection {
    ordered: Vec<ProjectedHunkMeta>,
    hunk_row_starts: Vec<usize>,
    total_rows: usize,
    high_risk_count: usize,
    normal_count: usize,
    boilerplate_count: usize,
    folded_boilerplate_count: usize,
    truncated: bool,
}

impl VirtualDiffProjection {
    /// Builds a prefix-sum row projection over `review` sorted `High -> Normal -> Boilerplate`.
    #[must_use]
    pub fn from_review(
        review: &HeadlessDiffReview,
        show_boilerplate: bool,
        truncated: bool,
    ) -> Self {
        let prioritized = review.prioritized_hunk_indices();
        let mut ordered = Vec::with_capacity(prioritized.len());
        let mut hunk_row_starts = Vec::with_capacity(prioritized.len());
        let mut total_rows = 0usize;
        let mut high_risk_count = 0usize;
        let mut normal_count = 0usize;
        let mut boilerplate_count = 0usize;
        let mut folded_boilerplate_count = 0usize;

        for (hunk_index, risk) in prioritized {
            let Some(hunk) = review.hunks.get(hunk_index) else {
                continue;
            };
            match risk {
                DiffHunkRisk::High => high_risk_count += 1,
                DiffHunkRisk::Normal => normal_count += 1,
                DiffHunkRisk::Boilerplate => boilerplate_count += 1,
            }
            let folded = risk == DiffHunkRisk::Boilerplate && !show_boilerplate;
            hunk_row_starts.push(total_rows);
            let line_count = if folded {
                folded_boilerplate_count += 1;
                0
            } else {
                hunk.text.lines().count().max(1)
            };
            ordered.push(ProjectedHunkMeta {
                hunk_index,
                risk,
                line_count,
                folded,
            });
            total_rows = total_rows.saturating_add(1 + line_count);
        }

        Self {
            ordered,
            hunk_row_starts,
            total_rows,
            high_risk_count,
            normal_count,
            boilerplate_count,
            folded_boilerplate_count,
            truncated,
        }
    }

    #[must_use]
    pub const fn total_rows(&self) -> usize {
        self.total_rows
    }

    #[must_use]
    pub fn hunk_count(&self) -> usize {
        self.ordered.len()
    }

    #[must_use]
    pub const fn high_risk_count(&self) -> usize {
        self.high_risk_count
    }

    #[must_use]
    pub const fn normal_count(&self) -> usize {
        self.normal_count
    }

    #[must_use]
    pub const fn boilerplate_count(&self) -> usize {
        self.boilerplate_count
    }

    #[must_use]
    pub const fn folded_boilerplate_count(&self) -> usize {
        self.folded_boilerplate_count
    }

    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Materializes a single virtual row in `O(log H)` via prefix-sum binary search.
    #[must_use]
    pub fn row_at(&self, review: &HeadlessDiffReview, row_index: usize) -> Option<VirtualDiffRow> {
        if row_index >= self.total_rows || self.ordered.is_empty() {
            return None;
        }
        let slot = self
            .hunk_row_starts
            .partition_point(|&start| start <= row_index)
            .saturating_sub(1);
        let meta = self.ordered.get(slot)?;
        let start = *self.hunk_row_starts.get(slot)?;
        let local = row_index.saturating_sub(start);
        let hunk = review.hunks.get(meta.hunk_index)?;
        let span = 1 + meta.line_count;

        let position = if span == 1 {
            RowPosition::Single
        } else if local == 0 {
            RowPosition::First
        } else if local + 1 == span {
            RowPosition::Last
        } else {
            RowPosition::Middle
        };

        let kind = if meta.folded {
            VirtualDiffRowKind::FoldedBanner {
                hunk_index: meta.hunk_index,
                path: hunk.path.clone(),
                line_count: hunk.text.lines().count().max(1),
                change_id: hunk.change_id,
            }
        } else if local == 0 {
            VirtualDiffRowKind::HunkHeader {
                hunk_index: meta.hunk_index,
                path: hunk.path.clone(),
                risk: meta.risk,
                line_count: meta.line_count,
                change_id: hunk.change_id,
                is_human_edit: hunk.is_human_edit,
            }
        } else {
            let line_index = local - 1;
            let text = hunk.text.lines().nth(line_index).unwrap_or("").to_owned();
            VirtualDiffRowKind::DiffLine {
                hunk_index: meta.hunk_index,
                line_index,
                text,
            }
        };

        Some(VirtualDiffRow {
            row_index,
            position,
            kind,
        })
    }

    /// Materializes a contiguous viewport range in `O(log H + range.len())`.
    #[must_use]
    pub fn slice(
        &self,
        review: &HeadlessDiffReview,
        range: core::ops::Range<usize>,
    ) -> Vec<VirtualDiffRow> {
        let start = range.start.min(self.total_rows);
        let end = range.end.min(self.total_rows);
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(end - start);
        for row_idx in start..end {
            if let Some(row) = self.row_at(review, row_idx) {
                out.push(row);
            }
        }
        out
    }
}

impl DiffReviewController for HeadlessDiffReview {
    fn set_scope(&mut self, mode: DiffScopeMode) {
        self.scope = mode;
    }

    fn reject_all(&mut self) -> Result<UndoToast, SurfaceError> {
        // Protect manual human edits while snapshotting rejected agent hunks (INV-SURF-17).
        let (human, agent): (Vec<_>, Vec<_>) = self.hunks.drain(..).partition(|h| h.is_human_edit);
        self.hunks = human;
        self.saved_agent_hunks = agent;
        self.toast_seq = self.toast_seq.wrapping_add(1);
        if self.toast_seq == 0 {
            self.toast_seq = 1;
        }

        let mut cp_hasher = Sha256::new();
        cp_hasher.update(b"srx.diff-checkpoint.v1");
        cp_hasher.update(self.toast_seq.to_le_bytes());
        cp_hasher.update((self.saved_agent_hunks.len() as u64).to_le_bytes());
        for hunk in &self.saved_agent_hunks {
            cp_hasher.update((hunk.path.len() as u64).to_le_bytes());
            cp_hasher.update(hunk.path.as_bytes());
            cp_hasher.update((hunk.text.len() as u64).to_le_bytes());
            cp_hasher.update(hunk.text.as_bytes());
            cp_hasher.update(hunk.change_id.0);
        }
        let cp_digest_bytes = cp_hasher.finalize();
        let mut checkpoint_ref = [0u8; 32];
        checkpoint_ref.copy_from_slice(&cp_digest_bytes);

        let mut id_hasher = Sha256::new();
        id_hasher.update(b"srx.toast.v1");
        id_hasher.update(self.toast_seq.to_le_bytes());
        id_hasher.update(checkpoint_ref);
        let id_digest = id_hasher.finalize();
        let mut toast_id = [0u8; 16];
        toast_id.copy_from_slice(&id_digest[..16]);

        let toast = UndoToast {
            toast_id,
            ttl_ms: DEFAULT_UNDO_TOAST_TTL_MS,
            checkpoint_ref: ContentDigest(checkpoint_ref),
            paused: false,
            remaining_ms: DEFAULT_UNDO_TOAST_TTL_MS,
        };
        self.active_toast = Some(toast.clone());
        Ok(toast)
    }

    fn restore_toast(&mut self, toast_id: [u8; 16]) -> Result<(), SurfaceError> {
        match &self.active_toast {
            Some(toast) if toast.toast_id == toast_id => {
                self.hunks.append(&mut self.saved_agent_hunks);
                self.active_toast = None;
                Ok(())
            }
            _ => Err(SurfaceError::Platform(
                "undo toast expired or missing".to_owned(),
            )),
        }
    }
}

/// Segment classes audited by `/context` (`U-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSegmentKind {
    SystemPrompt,
    SkillStub,
    Memory,
    Rules,
    DeferredMcpBlock,
}

/// Exact byte and token total for one `/context` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSegment {
    pub kind: ContextSegmentKind,
    pub label: String,
    pub bytes: u64,
    pub tokens: u64,
}

/// Live `/context` audit snapshot and throughput meter (`U-07`, `VER-SURF-21`).
#[derive(Debug, Clone, PartialEq)]
pub struct ContextAuditSnapshot {
    pub segments: Vec<ContextSegment>,
    pub total_bytes: u64,
    pub total_tokens: u64,
    pub tokens_per_sec: f32,
}

impl ContextAuditSnapshot {
    /// Computes exact saturating totals from `segments`, clamping invalid throughput to `0.0`.
    pub fn from_segments(segments: Vec<ContextSegment>, tokens_per_sec: f32) -> Self {
        let total_bytes = segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.bytes));
        let total_tokens = segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.tokens));
        let safe_tps = if tokens_per_sec.is_finite() && tokens_per_sec >= 0.0 {
            tokens_per_sec
        } else {
            0.0
        };
        Self {
            segments,
            total_bytes,
            total_tokens,
            tokens_per_sec: safe_tps,
        }
    }
}

/// High-contrast theme tokens for streaming inline Mermaid blocks (`U-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MermaidThemeTokens {
    pub background: ColorToken,
    pub foreground: ColorToken,
    pub edge: ColorToken,
    pub accent: ColorToken,
    pub min_contrast_ratio_pct: u16,
}

/// Bounded incremental layout cap for streaming Markdown and Mermaid (`U-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLayoutBudget {
    pub max_nodes_per_frame: u32,
    pub max_frame_us: u32,
    pub theme: MermaidThemeTokens,
}

/// Host metric series rendered by compact sparklines (`U-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceMetricKind {
    CpuPct,
    RamBytes,
    GpuLoadPct,
    VramBytes,
    PowerMilliwatts,
    DiskFreeBytes,
}

/// Bounded sparkline history ring pulled from `srx diag top` (`U-10`, `VER-SURF-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSparkline {
    pub kind: ResourceMetricKind,
    pub samples: Vec<u64>,
    pub max_samples: usize,
    pub source: &'static str,
}

impl ResourceSparkline {
    /// Creates an empty sparkline ring capped at `max_samples`.
    pub fn new(kind: ResourceMetricKind, max_samples: usize) -> Self {
        Self {
            kind,
            samples: Vec::with_capacity(max_samples.min(64)),
            max_samples: max_samples.max(1),
            source: "srx diag top",
        }
    }

    /// Appends one sample, dropping oldest entries past `max_samples`.
    pub fn push(&mut self, sample: u64) {
        let cap = self.max_samples.max(1);
        if self.samples.len() >= cap {
            let drop_count = self.samples.len().saturating_add(1).saturating_sub(cap);
            self.samples.drain(..drop_count);
        }
        self.samples.push(sample);
    }
}

/// Provider feeding `ResourceSparkline` widgets.
pub trait SparklineProvider: Send + Sync {
    fn snapshot(
        &self,
        kind: ResourceMetricKind,
        max_samples: usize,
    ) -> Result<ResourceSparkline, SurfaceError>;
}

/// Target surface selected automatically or via CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceChoice {
    Cli,
    Tui,
    Gui,
    Web,
    TvKiosk,
}

/// Auto-select resolver matching `specs/surfaces.md` Section 1.3.
#[derive(Clone, Copy, Debug, Default)]
pub struct SurfaceSelector;

impl SurfaceSelector {
    /// Selects the startup surface from explicit override and host capabilities.
    pub fn select(
        explicit: Option<SurfaceChoice>,
        is_tty: bool,
        has_ssh: bool,
        has_display: bool,
        is_tv_os: bool,
    ) -> SurfaceChoice {
        Self::select_with_term_dumb(explicit, is_tty, has_ssh, has_display, is_tv_os, false)
    }

    /// Selects the startup surface with explicit `TERM=dumb` detection (`design/morph.md`).
    pub fn select_with_term_dumb(
        explicit: Option<SurfaceChoice>,
        is_tty: bool,
        has_ssh: bool,
        has_display: bool,
        is_tv_os: bool,
        term_dumb: bool,
    ) -> SurfaceChoice {
        if let Some(choice) = explicit {
            return choice;
        }
        if !is_tty {
            return SurfaceChoice::Cli;
        }
        if has_ssh || !has_display || term_dumb {
            return SurfaceChoice::Tui;
        }
        if is_tv_os {
            return SurfaceChoice::TvKiosk;
        }
        SurfaceChoice::Gui
    }
}

/// Maximum `WebGPU` device re-initialization budget before falling back to `Canvas2D` (`CUJ 3`).
pub const WEB_GPU_REINIT_BUDGET_MS: u64 = 2_000;

/// Active browser render backend for `srx-web` (`CUJ 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebRenderBackend {
    WebGpu,
    Canvas2dFallback,
}

/// Reason `srx-web` transitioned from `WebGPU` to `Canvas2D` (`CUJ 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebGpuFallbackReason {
    NoNavigatorGpu,
    AdapterInitFailed,
    DeviceLostTwice,
    UserForced,
}

/// Failover state machine for `srx-web` `WebGPU` to `Canvas2D` (`CUJ 3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebGpuFailoverState {
    pub backend: WebRenderBackend,
    pub fallback_reason: Option<WebGpuFallbackReason>,
    pub loss_count: u32,
    pub session_auth_intact: bool,
    pub manifest_intact: bool,
}

impl Default for WebGpuFailoverState {
    fn default() -> Self {
        Self::new(true)
    }
}

impl WebGpuFailoverState {
    /// Initializes failover state from `navigator.gpu` availability.
    pub fn new(navigator_gpu_available: bool) -> Self {
        if navigator_gpu_available {
            Self {
                backend: WebRenderBackend::WebGpu,
                fallback_reason: None,
                loss_count: 0,
                session_auth_intact: true,
                manifest_intact: true,
            }
        } else {
            Self {
                backend: WebRenderBackend::Canvas2dFallback,
                fallback_reason: Some(WebGpuFallbackReason::NoNavigatorGpu),
                loss_count: 0,
                session_auth_intact: true,
                manifest_intact: true,
            }
        }
    }

    /// Handles adapter initialization failure during browser boot.
    pub fn on_adapter_init_failed(&mut self) {
        self.backend = WebRenderBackend::Canvas2dFallback;
        self.fallback_reason = Some(WebGpuFallbackReason::AdapterInitFailed);
    }

    /// Handles a `GPUDevice.lost` event and returns `true` when re-init should run.
    pub fn on_device_lost(&mut self, reinit_elapsed_ms: u64) -> bool {
        if self.backend == WebRenderBackend::Canvas2dFallback {
            return false;
        }
        self.loss_count = self.loss_count.saturating_add(1);
        if self.loss_count == 1 && reinit_elapsed_ms <= WEB_GPU_REINIT_BUDGET_MS {
            true
        } else {
            self.backend = WebRenderBackend::Canvas2dFallback;
            self.fallback_reason = Some(WebGpuFallbackReason::DeviceLostTwice);
            false
        }
    }

    /// Forces `Canvas2D` fallback by user configuration.
    pub fn force_canvas2d(&mut self) {
        self.backend = WebRenderBackend::Canvas2dFallback;
        self.fallback_reason = Some(WebGpuFallbackReason::UserForced);
    }
}

/// Swarm slash commands dispatched over IPC without linking `srx-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SwarmSlashCommand {
    Hyperplan,
    Brainstorm,
    Map,
    Scout,
    PlanReview,
    Work,
    Loop,
}

/// Parsed flags and positional topic for a swarm slash command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlashCommandArgs {
    pub topic: String,
    pub dry_run: bool,
    pub json: bool,
    pub epic: Option<String>,
    pub budget_micro_usd: Option<u64>,
    pub max_rounds: Option<u32>,
    #[serde(default)]
    pub council: bool,
    #[serde(default)]
    pub verify_cmd: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
}

/// IPC dispatch envelope produced by `srx-kit` for CLI, TUI, and Desktop surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlashDispatchEnvelope {
    pub command: SwarmSlashCommand,
    pub rpc_kind: u16,
    pub args: SlashCommandArgs,
    pub expanded_from_alias: Option<(String, String)>,
}

const FORBIDDEN_SLASH_FLAGS: &[&str] = &[
    "--sandbox",
    "--no-sandbox",
    "--bypass-sandbox",
    "--disable-sandbox",
    "--autonomy",
    "--egress",
    "--tier3-override",
    "--tier-3-override",
    "--dangerously-skip-permissions",
    "--skip-permissions",
    "--allow-untrusted",
    "--yolo",
];

fn split_slash_tokens(input: &str) -> Result<Vec<String>, SurfaceError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in input.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err(SurfaceError::Platform(
            "unterminated quote in slash command".to_owned(),
        ));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Parses `/hyperplan`, `/brainstorm`, `/map`, `/scout`, `/work`, `/loop`, and `/goal`.
/// Returns `Ok(None)` when `input` does not invoke one of these commands.
pub fn parse_swarm_slash_command(
    input: &str,
    expanded_from_alias: Option<(String, String)>,
) -> Result<Option<SlashDispatchEnvelope>, SurfaceError> {
    if input.len() > MAX_SLASH_COMMAND_BYTES {
        return Err(SurfaceError::Platform(
            "slash command exceeds maximum length".to_owned(),
        ));
    }
    if input
        .chars()
        .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c))
    {
        return Err(SurfaceError::Platform(
            "slash command contains forbidden control or bidi characters".to_owned(),
        ));
    }
    if let Some((alias, expanded)) = &expanded_from_alias
        && (alias
            .chars()
            .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c))
            || expanded
                .chars()
                .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c)))
    {
        return Err(SurfaceError::Platform(
            "expanded alias contains forbidden control or bidi characters".to_owned(),
        ));
    }
    let trimmed = input.trim();
    if !trimmed.starts_with('/') {
        return Ok(None);
    }
    let token_vec = split_slash_tokens(trimmed)?;
    let mut tokens = token_vec.iter().map(String::as_str);
    let Some(cmd_tok) = tokens.next() else {
        return Ok(None);
    };
    let (command, rpc_kind) = match cmd_tok {
        "/hyperplan" => (
            SwarmSlashCommand::Hyperplan,
            srx_proto::rpc_kind::PLAN_PROPOSE,
        ),
        "/brainstorm" => (
            SwarmSlashCommand::Brainstorm,
            srx_proto::rpc_kind::PLAN_PROPOSE,
        ),
        "/map" => (
            SwarmSlashCommand::Map,
            srx_proto::rpc_kind::INDEX_RANGE_START,
        ),
        "/scout" => (
            SwarmSlashCommand::Scout,
            srx_proto::rpc_kind::INDEX_RANGE_START,
        ),
        "/work" => (
            SwarmSlashCommand::Work,
            srx_proto::rpc_kind::SWARM_WORK_DISPATCH,
        ),
        "/loop" | "/goal" => (
            SwarmSlashCommand::Loop,
            srx_proto::rpc_kind::SWARM_LOOP_START,
        ),
        _ => return Ok(None),
    };

    let mut args = SlashCommandArgs::default();
    let mut topic_parts = Vec::new();
    while let Some(tok) = tokens.next() {
        let flag_name = tok.split('=').next().unwrap_or(tok);
        let normalized_flag = flag_name.to_ascii_lowercase().replace('_', "-");
        if FORBIDDEN_SLASH_FLAGS.contains(&normalized_flag.as_str()) {
            return Err(SurfaceError::Platform(format!(
                "forbidden privilege flag `{flag_name}` in slash command"
            )));
        }
        if tok == "--dry-run" {
            args.dry_run = true;
        } else if tok == "--json" {
            args.json = true;
        } else if tok == "--council" {
            args.council = true;
        } else if let Some(val) = tok.strip_prefix("--verify=") {
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform(
                    "empty value for --verify".to_owned(),
                ));
            }
            args.verify_cmd = Some(val.to_owned());
        } else if tok == "--verify" {
            let val = tokens
                .next()
                .ok_or_else(|| SurfaceError::Platform("missing value for --verify".to_owned()))?;
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform(
                    "empty value for --verify".to_owned(),
                ));
            }
            args.verify_cmd = Some(val.to_owned());
        } else if let Some(val) = tok.strip_prefix("--preset=") {
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform(
                    "empty value for --preset".to_owned(),
                ));
            }
            args.preset = Some(val.to_owned());
        } else if tok == "--preset" {
            let val = tokens
                .next()
                .ok_or_else(|| SurfaceError::Platform("missing value for --preset".to_owned()))?;
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform(
                    "empty value for --preset".to_owned(),
                ));
            }
            args.preset = Some(val.to_owned());
        } else if let Some(val) = tok.strip_prefix("--epic=") {
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform("empty value for --epic".to_owned()));
            }
            args.epic = Some(val.to_owned());
        } else if tok == "--epic" {
            let val = tokens
                .next()
                .ok_or_else(|| SurfaceError::Platform("missing value for --epic".to_owned()))?;
            if val.trim().is_empty() {
                return Err(SurfaceError::Platform("empty value for --epic".to_owned()));
            }
            args.epic = Some(val.to_owned());
        } else if let Some(val) = tok.strip_prefix("--budget=") {
            let parsed = val
                .parse::<u64>()
                .map_err(|_| SurfaceError::Platform(format!("invalid --budget value `{val}`")))?;
            args.budget_micro_usd = Some(parsed);
        } else if tok == "--budget" {
            let val = tokens
                .next()
                .ok_or_else(|| SurfaceError::Platform("missing value for --budget".to_owned()))?;
            let parsed = val
                .parse::<u64>()
                .map_err(|_| SurfaceError::Platform(format!("invalid --budget value `{val}`")))?;
            args.budget_micro_usd = Some(parsed);
        } else if let Some(val) = tok.strip_prefix("--max-rounds=") {
            let parsed = val.parse::<u32>().map_err(|_| {
                SurfaceError::Platform(format!("invalid --max-rounds value `{val}`"))
            })?;
            if parsed == 0 || parsed > MAX_SLASH_ROUNDS {
                return Err(SurfaceError::Platform(format!(
                    "--max-rounds must be in 1..={MAX_SLASH_ROUNDS}"
                )));
            }
            args.max_rounds = Some(parsed);
        } else if tok == "--max-rounds" {
            let val = tokens.next().ok_or_else(|| {
                SurfaceError::Platform("missing value for --max-rounds".to_owned())
            })?;
            let parsed = val.parse::<u32>().map_err(|_| {
                SurfaceError::Platform(format!("invalid --max-rounds value `{val}`"))
            })?;
            if parsed == 0 || parsed > MAX_SLASH_ROUNDS {
                return Err(SurfaceError::Platform(format!(
                    "--max-rounds must be in 1..={MAX_SLASH_ROUNDS}"
                )));
            }
            args.max_rounds = Some(parsed);
        } else {
            topic_parts.push(tok);
        }
    }
    args.topic = topic_parts.join(" ");

    if command == SwarmSlashCommand::Loop
        && !args.dry_run
        && args.verify_cmd.as_deref().unwrap_or("").trim().is_empty()
    {
        return Err(SurfaceError::Platform(
            "mandatory --verify <cmd> required for /loop".to_owned(),
        ));
    }

    Ok(Some(SlashDispatchEnvelope {
        command,
        rpc_kind,
        args,
        expanded_from_alias,
    }))
}

/// Top-level Settings pane section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SettingsSection {
    #[default]
    Preferences,
    Agent,
    System,
}

/// High-level permission preset mapped fail-closed onto `Cedar` policy tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PermissionPreset {
    Strict,
    #[default]
    RequestReview,
    ProceedInSandbox,
    Auto,
}

/// Access policy tri-state for non-workspace files and network access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum AccessPolicyMode {
    #[default]
    Deny,
    Ask,
    Allow,
}

/// Project-scoped override subset; untrusted repo overrides can only tighten global rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSettingsOverride {
    pub file_access: Option<AccessPolicyMode>,
    pub internet_access: Option<AccessPolicyMode>,
    pub sandbox_enabled: Option<bool>,
    pub preset: Option<PermissionPreset>,
    pub browser_allowlist: Vec<String>,
    #[serde(default)]
    pub default_thread_provider: Option<String>,
    #[serde(default)]
    pub default_thread_env_mode: Option<String>,
    #[serde(default)]
    pub default_prompt_delivery: Option<String>,
    #[serde(default)]
    pub auto_checkpoint_per_turn: Option<bool>,
    #[serde(default)]
    pub default_pr_base_branch: Option<String>,
    #[serde(default)]
    pub t3_untrusted_hooks_blocked: Option<bool>,
    #[serde(default)]
    pub require_approval_for_new_devices: Option<bool>,
    #[serde(default)]
    pub roam_a2a_enabled: Option<bool>,
    #[serde(default)]
    pub roam_widgets_sandbox_only: Option<bool>,
}

fn default_thread_provider() -> String {
    "claude".to_owned()
}

fn default_thread_env_mode() -> String {
    "worktree".to_owned()
}

fn default_prompt_delivery() -> String {
    "steer".to_owned()
}

fn default_pr_base_branch() -> String {
    "main".to_owned()
}

fn default_control_plane_port() -> u16 {
    3773
}

fn default_true() -> bool {
    true
}

fn default_roam_start_app() -> String {
    "home".to_owned()
}

fn default_roam_chat_mode() -> String {
    "auto".to_owned()
}

fn default_roam_detail_level() -> u8 {
    2
}

fn default_roam_text_zoom() -> u16 {
    100
}

fn default_roam_backup_target() -> String {
    "disabled".to_owned()
}

fn default_work_mode() -> String {
    "software_engineering".to_owned()
}

/// Shared headless settings model across Desktop, TUI, Web, and Mobile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSettingsModel {
    pub active_model: String,
    pub thinking_level: String,
    pub preset: PermissionPreset,
    pub sandbox_enabled: bool,
    pub non_workspace_file_access: AccessPolicyMode,
    pub internet_access: AccessPolicyMode,
    pub command_allowlist: Vec<String>,
    pub command_denylist: Vec<String>,
    pub browser_allowlist: Vec<String>,
    pub notifications_enabled: bool,
    pub keep_awake: bool,
    pub require_approval_for_new_devices: bool,
    pub appearance_theme: String,
    #[serde(default = "default_thread_provider")]
    pub default_thread_provider: String,
    #[serde(default = "default_thread_env_mode")]
    pub default_thread_env_mode: String,
    #[serde(default = "default_prompt_delivery")]
    pub default_prompt_delivery: String,
    #[serde(default = "default_true")]
    pub auto_checkpoint_per_turn: bool,
    #[serde(default = "default_pr_base_branch")]
    pub default_pr_base_branch: String,
    #[serde(default = "default_control_plane_port")]
    pub control_plane_port: u16,
    #[serde(default)]
    pub control_plane_port_offset: u16,
    #[serde(default = "default_true")]
    pub t3_untrusted_hooks_blocked: bool,
    #[serde(default = "default_true")]
    pub show_byo_quota_telemetry: bool,
    #[serde(default = "default_roam_start_app")]
    pub roam_start_app: String,
    #[serde(default = "default_roam_chat_mode")]
    pub roam_chat_mode_default: String,
    #[serde(default = "default_roam_detail_level")]
    pub roam_transcript_detail_level: u8,
    #[serde(default = "default_roam_text_zoom")]
    pub roam_text_zoom_pct: u16,
    #[serde(default)]
    pub roam_show_all_things: bool,
    #[serde(default = "default_true")]
    pub roam_place_inherit_default: bool,
    #[serde(default)]
    pub roam_public_hosts: Vec<String>,
    #[serde(default)]
    pub roam_a2a_enabled: bool,
    #[serde(default = "default_true")]
    pub roam_canvas_follow_enabled: bool,
    #[serde(default = "default_true")]
    pub roam_widgets_sandbox_only: bool,
    #[serde(default = "default_roam_backup_target")]
    pub roam_backup_target: String,
    #[serde(default)]
    pub roam_onboarding_completed: bool,
    #[serde(default = "default_work_mode")]
    pub work_mode: String,
    #[serde(default)]
    pub browser_tab_muted: bool,
}

impl Default for WorkspaceSettingsModel {
    fn default() -> Self {
        Self {
            active_model: "local-default".to_owned(),
            thinking_level: "high".to_owned(),
            preset: PermissionPreset::RequestReview,
            sandbox_enabled: true,
            non_workspace_file_access: AccessPolicyMode::Ask,
            internet_access: AccessPolicyMode::Ask,
            command_allowlist: Vec::new(),
            command_denylist: Vec::new(),
            browser_allowlist: Vec::new(),
            notifications_enabled: true,
            keep_awake: false,
            require_approval_for_new_devices: true,
            appearance_theme: "sharbh-dark".to_owned(),
            default_thread_provider: default_thread_provider(),
            default_thread_env_mode: default_thread_env_mode(),
            default_prompt_delivery: default_prompt_delivery(),
            auto_checkpoint_per_turn: true,
            default_pr_base_branch: default_pr_base_branch(),
            control_plane_port: default_control_plane_port(),
            control_plane_port_offset: 0,
            t3_untrusted_hooks_blocked: true,
            show_byo_quota_telemetry: true,
            roam_start_app: default_roam_start_app(),
            roam_chat_mode_default: default_roam_chat_mode(),
            roam_transcript_detail_level: default_roam_detail_level(),
            roam_text_zoom_pct: default_roam_text_zoom(),
            roam_show_all_things: false,
            roam_place_inherit_default: true,
            roam_public_hosts: Vec::new(),
            roam_a2a_enabled: false,
            roam_canvas_follow_enabled: true,
            roam_widgets_sandbox_only: true,
            roam_backup_target: default_roam_backup_target(),
            roam_onboarding_completed: false,
            work_mode: default_work_mode(),
            browser_tab_muted: false,
        }
    }
}

fn preset_rank(p: PermissionPreset) -> u8 {
    match p {
        PermissionPreset::Strict => 0,
        PermissionPreset::RequestReview => 1,
        PermissionPreset::ProceedInSandbox => 2,
        PermissionPreset::Auto => 3,
    }
}

impl WorkspaceSettingsModel {
    /// Resolves effective settings for a project, enforcing tighten-only precedence for untrusted repos.
    pub fn effective_for_project(
        &self,
        ov: &ProjectSettingsOverride,
        trusted_repo_head: bool,
    ) -> Self {
        let mut eff = self.clone();
        if let Some(fa) = ov.file_access {
            eff.non_workspace_file_access = if trusted_repo_head {
                fa
            } else {
                eff.non_workspace_file_access.min(fa)
            };
        }
        if let Some(ia) = ov.internet_access {
            eff.internet_access = if trusted_repo_head {
                ia
            } else {
                eff.internet_access.min(ia)
            };
        }
        if let Some(sb) = ov.sandbox_enabled {
            eff.sandbox_enabled = if trusted_repo_head {
                sb
            } else {
                eff.sandbox_enabled || sb
            };
        }
        if let Some(p) = ov.preset {
            eff.preset = if trusted_repo_head || preset_rank(p) <= preset_rank(eff.preset) {
                p
            } else {
                eff.preset
            };
        }
        if !ov.browser_allowlist.is_empty() {
            if trusted_repo_head {
                eff.browser_allowlist = ov.browser_allowlist.clone();
            } else {
                eff.browser_allowlist.retain(|existing| {
                    ov.browser_allowlist
                        .iter()
                        .any(|cand| cand.eq_ignore_ascii_case(existing))
                });
            }
        }
        if trusted_repo_head {
            if let Some(ref p) = ov.default_thread_provider {
                eff.default_thread_provider = p.clone();
            }
            if let Some(ref m) = ov.default_thread_env_mode {
                eff.default_thread_env_mode = m.clone();
            }
            if let Some(ref d) = ov.default_prompt_delivery {
                eff.default_prompt_delivery = d.clone();
            }
            if let Some(ref b) = ov.default_pr_base_branch {
                eff.default_pr_base_branch = b.clone();
            }
        }
        if let Some(ac) = ov.auto_checkpoint_per_turn {
            eff.auto_checkpoint_per_turn = if trusted_repo_head {
                ac
            } else {
                eff.auto_checkpoint_per_turn || ac
            };
        }
        if let Some(blocked) = ov.t3_untrusted_hooks_blocked {
            eff.t3_untrusted_hooks_blocked = if trusted_repo_head {
                blocked
            } else {
                eff.t3_untrusted_hooks_blocked || blocked
            };
        }
        if let Some(req) = ov.require_approval_for_new_devices {
            eff.require_approval_for_new_devices = if trusted_repo_head {
                req
            } else {
                eff.require_approval_for_new_devices || req
            };
        }
        if let Some(a2a) = ov.roam_a2a_enabled {
            eff.roam_a2a_enabled = if trusted_repo_head {
                a2a
            } else {
                eff.roam_a2a_enabled && a2a
            };
        }
        if let Some(sandbox_only) = ov.roam_widgets_sandbox_only {
            eff.roam_widgets_sandbox_only = if trusted_repo_head {
                sandbox_only
            } else {
                eff.roam_widgets_sandbox_only || sandbox_only
            };
        }
        eff
    }

    /// Returns searchable setting keys matching `query` (case-insensitive).
    pub fn search_settings(&self, query: &str) -> Vec<(SettingsSection, &'static str, String)> {
        let q = query.trim().to_ascii_lowercase();
        let all = [
            (
                SettingsSection::Preferences,
                "Theme",
                self.appearance_theme.clone(),
            ),
            (
                SettingsSection::Preferences,
                "Notifications",
                self.notifications_enabled.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Work Mode",
                self.work_mode.clone(),
            ),
            (
                SettingsSection::Preferences,
                "Browser Tab Muted",
                self.browser_tab_muted.to_string(),
            ),
            (SettingsSection::Agent, "Model", self.active_model.clone()),
            (
                SettingsSection::Agent,
                "Thinking Level",
                self.thinking_level.clone(),
            ),
            (
                SettingsSection::Agent,
                "Permission Preset",
                format!("{:?}", self.preset),
            ),
            (
                SettingsSection::Agent,
                "Terminal Sandbox",
                self.sandbox_enabled.to_string(),
            ),
            (
                SettingsSection::Agent,
                "Non-Workspace File Access",
                format!("{:?}", self.non_workspace_file_access),
            ),
            (
                SettingsSection::Agent,
                "Internet Access Policy",
                format!("{:?}", self.internet_access),
            ),
            (
                SettingsSection::Agent,
                "Browser Allowlist",
                format!("{} domains", self.browser_allowlist.len()),
            ),
            (
                SettingsSection::Agent,
                "Default Thread Provider",
                self.default_thread_provider.clone(),
            ),
            (
                SettingsSection::Agent,
                "Default Thread Environment",
                self.default_thread_env_mode.clone(),
            ),
            (
                SettingsSection::Agent,
                "Prompt Delivery Mode",
                self.default_prompt_delivery.clone(),
            ),
            (
                SettingsSection::Agent,
                "Auto Checkpoint Per Turn",
                self.auto_checkpoint_per_turn.to_string(),
            ),
            (
                SettingsSection::Agent,
                "Default PR Base Branch",
                self.default_pr_base_branch.clone(),
            ),
            (
                SettingsSection::Agent,
                "Block Untrusted t3.json Hooks",
                self.t3_untrusted_hooks_blocked.to_string(),
            ),
            (
                SettingsSection::Agent,
                "Show BYO Quota Telemetry",
                self.show_byo_quota_telemetry.to_string(),
            ),
            (
                SettingsSection::System,
                "Keep Computer Awake",
                self.keep_awake.to_string(),
            ),
            (
                SettingsSection::System,
                "Require Approval For New Devices",
                self.require_approval_for_new_devices.to_string(),
            ),
            (
                SettingsSection::System,
                "Control-Plane Port",
                self.control_plane_port.to_string(),
            ),
            (
                SettingsSection::System,
                "Control-Plane Port Offset",
                self.control_plane_port_offset.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Start App",
                self.roam_start_app.clone(),
            ),
            (
                SettingsSection::Agent,
                "Roam Default Chat Mode",
                self.roam_chat_mode_default.clone(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Transcript Detail Level",
                self.roam_transcript_detail_level.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Text Zoom Percent",
                self.roam_text_zoom_pct.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Show All Things",
                self.roam_show_all_things.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Place Inherit Default",
                self.roam_place_inherit_default.to_string(),
            ),
            (
                SettingsSection::System,
                "Roam Public Host Allowlist",
                format!("{} hosts", self.roam_public_hosts.len()),
            ),
            (
                SettingsSection::Agent,
                "Roam Agent-to-Agent (A2A)",
                self.roam_a2a_enabled.to_string(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Canvas Follow Peer View",
                self.roam_canvas_follow_enabled.to_string(),
            ),
            (
                SettingsSection::Agent,
                "Roam Widgets Sandbox Only",
                self.roam_widgets_sandbox_only.to_string(),
            ),
            (
                SettingsSection::System,
                "Roam Backup Target",
                self.roam_backup_target.clone(),
            ),
            (
                SettingsSection::Preferences,
                "Roam Onboarding Completed",
                self.roam_onboarding_completed.to_string(),
            ),
        ];
        all.into_iter()
            .filter(|(_, label, val)| {
                q.is_empty()
                    || label.to_ascii_lowercase().contains(&q)
                    || val.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }
}

/// Maps a [`WorkspaceSettingsModel`] search entry label to its canonical `.srx/config.toml` key.
///
/// Unmapped entries return `""` so [`setting_sync_scope`] fails closed to
/// [`srx_proto::ConfigSyncScope::LocalOnly`].
pub fn setting_config_key(section: SettingsSection, label: &str) -> &'static str {
    match (section, label) {
        (SettingsSection::Preferences, "Theme") => "surface.theme",
        (SettingsSection::Preferences, "Notifications") => "ui.notifications",
        (SettingsSection::Preferences, "Work Mode") => "ui.work_mode",
        (SettingsSection::Preferences, "Browser Tab Muted") => "ui.browser_tab_muted",
        (SettingsSection::Preferences, "Roam Start App") => "ui.roam_start_app",
        (SettingsSection::Preferences, "Roam Transcript Detail Level") => {
            "ui.roam_transcript_detail_level"
        }
        (SettingsSection::Preferences, "Roam Text Zoom Percent") => "ui.roam_text_zoom_pct",
        (SettingsSection::Preferences, "Roam Show All Things") => "ui.roam_show_all_things",
        (SettingsSection::Preferences, "Roam Place Inherit Default") => {
            "ui.roam_place_inherit_default"
        }
        (SettingsSection::Preferences, "Roam Canvas Follow Peer View") => {
            "ui.roam_canvas_follow_enabled"
        }
        (SettingsSection::Preferences, "Roam Onboarding Completed") => {
            "ui.roam_onboarding_completed"
        }
        (SettingsSection::Agent, "Prompt Delivery Mode") => "agent.followup_mode",
        (SettingsSection::Agent, "Permission Preset") => "security.autonomy",
        (SettingsSection::Agent, "Non-Workspace File Access") => {
            "security.non_workspace_file_access"
        }
        (SettingsSection::Agent, "Internet Access Policy") => "security.egress",
        (SettingsSection::Agent, "Browser Allowlist") => "security.browser_allowlist",
        (SettingsSection::Agent, "Block Untrusted t3.json Hooks") => {
            "security.t3_untrusted_hooks_blocked"
        }
        (SettingsSection::Agent, "Roam Agent-to-Agent (A2A)") => "security.roam_a2a_enabled",
        (SettingsSection::Agent, "Roam Widgets Sandbox Only") => {
            "security.roam_widgets_sandbox_only"
        }
        (SettingsSection::Agent, "Terminal Sandbox") => "sandbox.tier",
        (SettingsSection::System, "Require Approval For New Devices") => {
            "security.require_approval_for_new_devices"
        }
        (SettingsSection::System, "Control-Plane Port") => "daemon.control_plane_port",
        (SettingsSection::System, "Control-Plane Port Offset") => {
            "daemon.control_plane_port_offset"
        }
        (SettingsSection::System, "Keep Computer Awake") => "host.keep_awake",
        (SettingsSection::System, "Roam Public Host Allowlist") => "remote.roam_public_hosts",
        (SettingsSection::System, "Roam Backup Target") => "paths.roam_backup_target",
        _ => "",
    }
}

/// Classifies a settings UI row into its fail-closed [`srx_proto::ConfigSyncScope`].
pub fn setting_sync_scope(section: SettingsSection, label: &str) -> srx_proto::ConfigSyncScope {
    srx_proto::classify_config_sync_scope(setting_config_key(section, label))
}

/// Returns a short display badge describing a [`srx_proto::ConfigSyncScope`].
pub const fn sync_scope_badge(scope: srx_proto::ConfigSyncScope) -> &'static str {
    match scope {
        srx_proto::ConfigSyncScope::AppearanceWallboard => "Sync: Wallboard (Vault 0)",
        srx_proto::ConfigSyncScope::Workspace => "Sync: Workspace (Vault 1)",
        srx_proto::ConfigSyncScope::LocalOnly => "Local Only",
        srx_proto::ConfigSyncScope::SensitiveVault => "Sensitive Vault (ADR-0027)",
    }
}

/// Attached file or image digest displayed inside the ADE chat composer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAttachment {
    pub file_name: String,
    pub mime_type: String,
    pub byte_len: u64,
    pub blake3_hex: String,
}

/// Composer interaction mode (`Agent`, `Plan`, `Orchestrator`, or `Fast`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChatMode {
    #[default]
    Agent,
    Plan,
    Orchestrator,
    Fast,
}

/// Unified ADE chat composer view-model shared across Desktop, TUI, and Web.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatComposerState {
    pub input: String,
    pub slash_menu_open: bool,
    pub mention_menu_open: bool,
    /// Query and marked row of the `@` list. A different query starts at the first row.
    pub mention_sel: Option<(String, usize)>,
    pub mention_dismiss: Option<String>,
    pub attachments: Vec<MediaAttachment>,
    pub active_mode: ChatMode,
    pub selected_model: String,
    pub thinking_level: String,
}

impl Default for ChatComposerState {
    fn default() -> Self {
        Self {
            input: String::new(),
            slash_menu_open: false,
            mention_menu_open: false,
            mention_sel: None,
            mention_dismiss: None,
            attachments: Vec::new(),
            active_mode: ChatMode::Agent,
            selected_model: "local-default".to_owned(),
            thinking_level: "high".to_owned(),
        }
    }
}

#[cfg(test)]
mod antigravity_kit_tests {
    use super::*;

    #[test]
    fn setting_sync_scope_maps_all_four_tiers_and_fails_closed() {
        assert_eq!(
            setting_sync_scope(SettingsSection::Preferences, "Theme"),
            srx_proto::ConfigSyncScope::AppearanceWallboard
        );
        assert_eq!(
            setting_sync_scope(SettingsSection::Agent, "Prompt Delivery Mode"),
            srx_proto::ConfigSyncScope::Workspace
        );
        assert_eq!(
            setting_sync_scope(SettingsSection::Agent, "Terminal Sandbox"),
            srx_proto::ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            setting_sync_scope(SettingsSection::Agent, "Permission Preset"),
            srx_proto::ConfigSyncScope::SensitiveVault
        );
        assert_eq!(
            setting_sync_scope(SettingsSection::System, "Control-Plane Port"),
            srx_proto::ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            setting_sync_scope(SettingsSection::Preferences, "Unknown Setting"),
            srx_proto::ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            sync_scope_badge(srx_proto::ConfigSyncScope::AppearanceWallboard),
            "Sync: Wallboard (Vault 0)"
        );
        assert_eq!(
            sync_scope_badge(srx_proto::ConfigSyncScope::Workspace),
            "Sync: Workspace (Vault 1)"
        );
        assert_eq!(
            sync_scope_badge(srx_proto::ConfigSyncScope::LocalOnly),
            "Local Only"
        );
        assert_eq!(
            sync_scope_badge(srx_proto::ConfigSyncScope::SensitiveVault),
            "Sensitive Vault (ADR-0027)"
        );
    }

    #[test]
    fn untrusted_project_override_only_tightens() {
        let global = WorkspaceSettingsModel {
            sandbox_enabled: true,
            non_workspace_file_access: AccessPolicyMode::Ask,
            preset: PermissionPreset::RequestReview,
            ..WorkspaceSettingsModel::default()
        };
        let loosen = ProjectSettingsOverride {
            file_access: Some(AccessPolicyMode::Allow),
            internet_access: None,
            sandbox_enabled: Some(false),
            preset: Some(PermissionPreset::Auto),
            browser_allowlist: Vec::new(),
            t3_untrusted_hooks_blocked: Some(false),
            require_approval_for_new_devices: Some(false),
            ..ProjectSettingsOverride::default()
        };
        let eff = global.effective_for_project(&loosen, false);
        assert!(eff.sandbox_enabled);
        assert_eq!(eff.non_workspace_file_access, AccessPolicyMode::Ask);
        assert_eq!(eff.preset, PermissionPreset::RequestReview);
        assert!(eff.t3_untrusted_hooks_blocked);
        assert!(eff.require_approval_for_new_devices);

        let tighten = ProjectSettingsOverride {
            file_access: Some(AccessPolicyMode::Deny),
            internet_access: Some(AccessPolicyMode::Deny),
            sandbox_enabled: Some(true),
            preset: Some(PermissionPreset::Strict),
            browser_allowlist: vec!["localhost".to_owned()],
            default_thread_provider: Some("codex".to_owned()),
            default_thread_env_mode: Some("local".to_owned()),
            default_prompt_delivery: Some("queue".to_owned()),
            auto_checkpoint_per_turn: Some(false),
            default_pr_base_branch: Some("develop".to_owned()),
            ..ProjectSettingsOverride::default()
        };
        let eff2 = global.effective_for_project(&tighten, false);
        assert_eq!(eff2.non_workspace_file_access, AccessPolicyMode::Deny);
        assert_eq!(eff2.preset, PermissionPreset::Strict);
        // Untrusted repo cannot widen browser_allowlist or overwrite thread defaults / disable checkpoints.
        assert!(eff2.browser_allowlist.is_empty());
        assert_eq!(eff2.default_thread_provider, global.default_thread_provider);
        assert_eq!(eff2.default_thread_env_mode, global.default_thread_env_mode);
        assert_eq!(eff2.default_prompt_delivery, global.default_prompt_delivery);
        assert_eq!(
            eff2.auto_checkpoint_per_turn,
            global.auto_checkpoint_per_turn
        );
        assert_eq!(eff2.default_pr_base_branch, global.default_pr_base_branch);
        assert!(!eff2.search_settings("sandbox").is_empty());
        assert!(global.require_approval_for_new_devices);
        assert!(global.t3_untrusted_hooks_blocked);
        assert_eq!(global.control_plane_port, 3773);
        assert_eq!(global.default_thread_env_mode, "worktree");
        assert_eq!(global.default_prompt_delivery, "steer");
        assert!(!eff2.search_settings("device").is_empty());
        assert!(!global.search_settings("3773").is_empty());
        assert!(!global.search_settings("t3.json").is_empty());
        assert!(!global.search_settings("steer").is_empty());

        let mut scoped_global = global.clone();
        scoped_global.browser_allowlist =
            vec!["localhost".to_owned(), "docs.example.org".to_owned()];
        let untrusted_intersect = scoped_global.effective_for_project(
            &ProjectSettingsOverride {
                browser_allowlist: vec!["LOCALHOST".to_owned(), "evil.example".to_owned()],
                ..ProjectSettingsOverride::default()
            },
            false,
        );
        assert_eq!(
            untrusted_intersect.browser_allowlist,
            vec!["localhost".to_owned()]
        );

        let trusted_eff = global.effective_for_project(&loosen, true);
        assert!(!trusted_eff.t3_untrusted_hooks_blocked);
        assert!(!trusted_eff.require_approval_for_new_devices);

        let trusted_tighten = global.effective_for_project(&tighten, true);
        assert_eq!(
            trusted_tighten.browser_allowlist,
            vec!["localhost".to_owned()]
        );
        assert_eq!(trusted_tighten.default_thread_provider, "codex");
        assert_eq!(trusted_tighten.default_thread_env_mode, "local");
        assert_eq!(trusted_tighten.default_prompt_delivery, "queue");
        assert!(!trusted_tighten.auto_checkpoint_per_turn);
        assert_eq!(trusted_tighten.default_pr_base_branch, "develop");
    }

    #[test]
    fn classifies_diff_hunk_risk_and_formats_ambient_usage_badge() {
        assert_eq!(
            classify_hunk_risk("Cargo.lock", "+checksum = 1"),
            DiffHunkRisk::Boilerplate
        );
        assert_eq!(
            classify_hunk_risk("src/lib.rs", "+pub fn add() {}"),
            DiffHunkRisk::Normal
        );
        assert_eq!(
            classify_hunk_risk("policies/main.cedar", "+permit(principal);"),
            DiffHunkRisk::High
        );
        assert_eq!(
            classify_hunk_risk("src/net.rs", "+unsafe { ptr::read(p) }"),
            DiffHunkRisk::High
        );

        let review = HeadlessDiffReview {
            hunks: vec![
                ReviewHunkEntry {
                    path: "Cargo.lock".to_owned(),
                    text: "+a".to_owned(),
                    is_human_edit: false,
                    change_id: ChangeId([1u8; 16]),
                },
                ReviewHunkEntry {
                    path: "src/app.rs".to_owned(),
                    text: "+b".to_owned(),
                    is_human_edit: false,
                    change_id: ChangeId([2u8; 16]),
                },
                ReviewHunkEntry {
                    path: "crates/srx-policy/auth.rs".to_owned(),
                    text: "+c".to_owned(),
                    is_human_edit: false,
                    change_id: ChangeId([3u8; 16]),
                },
            ],
            ..HeadlessDiffReview::default()
        };
        let ordered = review.prioritized_hunk_indices();
        assert_eq!(
            ordered,
            vec![
                (2, DiffHunkRisk::High),
                (1, DiffHunkRisk::Normal),
                (0, DiffHunkRisk::Boilerplate),
            ]
        );
        assert_eq!(review.high_risk_count(), 1);
        assert_eq!(review.boilerplate_count(), 1);

        let (ok_lbl, ok_alert) = format_ambient_usage_badge(800, 100, 100_000, 500_000, "closed");
        assert_eq!(ok_lbl, "900 tok · $0.10/$0.50");
        assert!(!ok_alert);

        let (cap_lbl, cap_alert) =
            format_ambient_usage_badge(10_000, 2_500, 420_000, 500_000, "ok");
        assert_eq!(cap_lbl, "12.5k tok · $0.42/$0.50");
        assert!(cap_alert);

        let (open_lbl, open_alert) =
            format_ambient_usage_badge(10_000, 2_500, 450_000, 500_000, "open");
        assert_eq!(open_lbl, "12.5k tok · $0.45/$0.50 [OPEN]");
        assert!(open_alert);

        let (nocap_lbl, nocap_alert) =
            format_ambient_usage_badge(1_500_000, 0, 1_230_000, 0, "closed");
        assert_eq!(nocap_lbl, "1.5M tok · $1.23");
        assert!(!nocap_alert);

        let exact_80 = (u128::from(u64::MAX) * 80).div_ceil(100) as u64;
        let (_, below_alert) = format_ambient_usage_badge(100, 0, exact_80 - 1, u64::MAX, "closed");
        assert!(!below_alert);
        let (_, above_alert) = format_ambient_usage_badge(100, 0, exact_80, u64::MAX, "closed");
        assert!(above_alert);

        let (dirty_lbl, dirty_alert) =
            format_ambient_usage_badge(10, 0, 0, 100, "\x1b[31mopen\u{202E}\u{E0061}\n");
        assert!(dirty_alert);
        assert!(
            dirty_lbl.ends_with("[OPEN]"),
            "unexpected label: {dirty_lbl}"
        );
        assert!(!dirty_lbl.contains('\x1b'));
        assert!(!dirty_lbl.contains('\u{202E}'));
        assert!(!dirty_lbl.contains('\n'));

        for flag in [
            "--bypass-sandbox",
            "--disable-sandbox",
            "--skip-permissions",
            "--allow-untrusted",
            "--bypass_sandbox=true",
        ] {
            let cmd = format!("/work {flag} task");
            assert!(
                parse_swarm_slash_command(&cmd, None).is_err(),
                "expected forbidden flag rejection for {flag}"
            );
        }
    }

    #[test]
    fn virtual_diff_projection_scales_to_512_hunks_and_folds_boilerplate_lazily() {
        let mut hunks = Vec::with_capacity(MAX_PARSED_HUNKS);
        for i in 0..MAX_PARSED_HUNKS {
            let path = if i % 16 == 0 {
                format!("crates/srx-policy/auth_{i}.rs")
            } else if i % 5 == 0 {
                "Cargo.lock".to_owned()
            } else {
                format!("src/mod_{i}.rs")
            };
            let mut text = String::new();
            for line in 0..97 {
                if line > 0 {
                    text.push('\n');
                }
                text.push_str("+let x = ");
                text.push_str(&line.to_string());
                text.push(';');
            }
            let mut cid = [0u8; 16];
            cid[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            hunks.push(ReviewHunkEntry {
                path,
                text,
                is_human_edit: i == 0,
                change_id: ChangeId(cid),
            });
        }
        let review = HeadlessDiffReview {
            hunks,
            ..HeadlessDiffReview::default()
        };

        let folded = VirtualDiffProjection::from_review(&review, false, true);
        assert_eq!(folded.hunk_count(), MAX_PARSED_HUNKS);
        assert!(folded.is_truncated());
        assert!(folded.high_risk_count() > 0);
        assert!(folded.boilerplate_count() > 0);
        assert_eq!(
            folded.folded_boilerplate_count(),
            folded.boilerplate_count()
        );
        assert_eq!(
            folded.high_risk_count() + folded.normal_count() + folded.boilerplate_count(),
            MAX_PARSED_HUNKS
        );

        let expanded = VirtualDiffProjection::from_review(&review, true, false);
        assert!(!expanded.is_truncated());
        assert_eq!(expanded.folded_boilerplate_count(), 0);
        assert!(expanded.total_rows() > 50_000);

        let top = folded.slice(&review, 0..3);
        assert_eq!(top.len(), 3);
        assert_eq!(top[0].position, RowPosition::First);
        assert!(matches!(
            top[0].kind,
            VirtualDiffRowKind::HunkHeader {
                risk: DiffHunkRisk::High,
                ..
            }
        ));
        assert_eq!(top[1].position, RowPosition::Middle);
        assert!(matches!(top[1].kind, VirtualDiffRowKind::DiffLine { .. }));

        let tail_start = folded.total_rows() - folded.folded_boilerplate_count();
        let Some(banner) = folded.row_at(&review, tail_start) else {
            panic!("folded banner row");
        };
        assert_eq!(banner.position, RowPosition::Single);
        assert!(matches!(
            banner.kind,
            VirtualDiffRowKind::FoldedBanner { .. }
        ));
        assert_eq!(
            standardized_risk_label(DiffHunkRisk::High, false),
            "High Risk"
        );
        assert_eq!(
            standardized_risk_label(DiffHunkRisk::Boilerplate, true),
            "Boilerplate (folded)"
        );
        assert_eq!(
            standardized_risk_label(DiffHunkRisk::Boilerplate, false),
            "Boilerplate"
        );
        assert_eq!(
            standardized_risk_label(DiffHunkRisk::Normal, false),
            "Standard"
        );
        assert!(folded.row_at(&review, folded.total_rows()).is_none());
    }
}
