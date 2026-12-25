//! `OverlayDispatcher`, `KeybindingResolver`, `RenderGuard`, and throttled `AccessKit` adapter.

use crate::secret_compat::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use crate::{
    DiffScopeMode, DpadDir, PaneId, PaneKind, PartRegion, SurfaceError, WebRenderBackend,
    WorkspaceMode,
};
use serde::{Deserialize, Serialize};
use srx_editor::KeymapMode;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

/// Maximum buffered `AccessKit` semantic blocks before eviction of oldest entries.
pub const MAX_PENDING_A11Y_BLOCKS: usize = 1_024;
/// Maximum stacked overlays retained in [`OverlayDispatcher`].
pub const MAX_OVERLAY_STACK_DEPTH: usize = 64;
/// Maximum user-defined keybinding rules retained in [`KeybindingResolver`].
pub const MAX_KEYBINDING_RULES: usize = 4_096;
/// Maximum UTF-8 byte length for a keybinding chord or command identifier.
pub const MAX_KEYBINDING_FIELD_BYTES: usize = 256;

fn is_invisible_or_bidi_overlay_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}
/// Maximum retained live-region announcements before eviction of oldest entries.
pub const MAX_LIVE_ANNOUNCEMENTS: usize = 64;
/// Maximum length in bytes of raw input before ANSI removal and redaction.
pub const MAX_LIVE_REGION_RAW_BYTES: usize = 8_192;
/// Maximum length in bytes of a sanitized live-region announcement.
pub const MAX_LIVE_REGION_BYTES: usize = 512;
/// Minimum normative streaming `AccessKit` commit interval (`15 Hz` ceiling).
pub const A11Y_MIN_INTERVAL_MS: u64 = 66;
/// Maximum normative streaming `AccessKit` commit interval (`10 Hz` floor).
pub const A11Y_MAX_INTERVAL_MS: u64 = 100;
/// Minimum normative streaming `AccessKit` batch rate in Hz (`INV-SURF-12`).
pub const A11Y_MIN_STREAM_HZ: f64 = 10.0;
/// Maximum normative streaming `AccessKit` batch rate in Hz (`66 ms` => `15.15 Hz`).
pub const A11Y_MAX_STREAM_HZ: f64 = 15.2;
/// Maximum allowed wall-clock duration for an interactive focus or assertive flush (`1 ms`).
pub const A11Y_MAX_INTERACTIVE_FLUSH_US: u64 = 1_000;
/// Normative ASD-STE100 micro-hint displayed when `Esc` is pressed on an open approval capsule (`VER-SURF-27`).
pub const APPROVAL_ESC_MICRO_HINT: &str =
    "Approval pending. Press Alt+A to minimize, or choose Allow or Deny.";
const MAX_CONTEXT_EXPR_DEPTH: usize = 64;

/// Overlay layer kinds managed by [`OverlayDispatcher`] (`VER-SURF-27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    Palette,
    Search,
    Modal,
    MorphPopover,
    ApprovalCard,
    UndoToast,
    WebViewHost,
}

impl OverlayKind {
    /// Returns `true` when `Esc` is forbidden from dismissing or denying this overlay.
    pub const fn ignores_escape(self) -> bool {
        matches!(self, Self::ApprovalCard | Self::UndoToast)
    }

    /// Returns `true` when opening this overlay must hide native child WebViews (`INV-GUI-08`).
    pub const fn occludes_webview(self) -> bool {
        matches!(
            self,
            Self::Palette | Self::Search | Self::Modal | Self::ApprovalCard
        )
    }
}

/// Strict LIFO overlay stack enforcing `Esc` safety and `WebViewOcclusion`.
#[derive(Debug, Default)]
pub struct OverlayDispatcher {
    stack: Vec<OverlayKind>,
}

impl OverlayDispatcher {
    /// Creates an empty overlay stack.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes an overlay onto the top of the LIFO stack up to [`MAX_OVERLAY_STACK_DEPTH`].
    pub fn push(&mut self, kind: OverlayKind) {
        if self.stack.len() >= MAX_OVERLAY_STACK_DEPTH {
            return;
        }
        self.stack.push(kind);
    }

    /// Returns `true` when any modal or approval card must hide native WebViews.
    pub fn webview_occluded(&self) -> bool {
        self.stack.iter().any(|k| k.occludes_webview())
    }

    /// Returns `true` when an active overlay traps landmark focus (`Palette`, `Search`, `Modal`, `ApprovalCard`).
    pub fn has_focus_trap(&self) -> bool {
        self.webview_occluded()
    }

    /// Pops the top overlay when it is `Esc`-dismissible, never reaching behind protected overlays.
    pub fn handle_escape(&mut self) -> Option<OverlayKind> {
        if self.stack.last().is_some_and(|k| !k.ignores_escape()) {
            self.stack.pop()
        } else {
            None
        }
    }

    /// Returns the topmost active overlay, if any.
    #[must_use]
    pub fn top(&self) -> Option<OverlayKind> {
        self.stack.last().copied()
    }

    /// Returns `true` when `kind` is currently present on the overlay stack.
    #[must_use]
    pub fn contains(&self, kind: OverlayKind) -> bool {
        self.stack.contains(&kind)
    }

    /// Explicitly removes the topmost matching `kind` after an intentional user action.
    pub fn dismiss(&mut self, kind: OverlayKind) -> bool {
        if let Some(idx) = self.stack.iter().rposition(|k| *k == kind) {
            self.stack.remove(idx);
            true
        } else {
            false
        }
    }

    /// Pops the topmost overlay regardless of `ignores_escape()` after explicit confirmation.
    pub fn pop_protected(&mut self) -> Option<OverlayKind> {
        self.stack.pop()
    }

    /// Returns the current stack depth.
    pub fn len(&self) -> usize {
        self.stack.len()
    }

    /// Returns `true` when no overlays remain open.
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }
}

/// Boolean context expression guarding keybinding activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextKeyExpr {
    Flag(String),
    Not(Box<ContextKeyExpr>),
    And(Box<ContextKeyExpr>, Box<ContextKeyExpr>),
    Or(Box<ContextKeyExpr>, Box<ContextKeyExpr>),
}

impl ContextKeyExpr {
    /// Evaluates the expression against active context flags with bounded recursion depth.
    pub fn eval(&self, active_flags: &BTreeSet<String>) -> bool {
        self.eval_bounded(active_flags, 0)
    }

    fn eval_bounded(&self, active_flags: &BTreeSet<String>, depth: usize) -> bool {
        if depth >= MAX_CONTEXT_EXPR_DEPTH {
            return false;
        }
        match self {
            Self::Flag(name) => active_flags.contains(name),
            Self::Not(inner) => !inner.eval_bounded(active_flags, depth + 1),
            Self::And(a, b) => {
                a.eval_bounded(active_flags, depth + 1) && b.eval_bounded(active_flags, depth + 1)
            }
            Self::Or(a, b) => {
                a.eval_bounded(active_flags, depth + 1) || b.eval_bounded(active_flags, depth + 1)
            }
        }
    }
}

/// One root keybinding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeybindingRule {
    pub chord: String,
    pub mode: Option<KeymapMode>,
    pub when: Option<ContextKeyExpr>,
    pub command_id: String,
}

/// Policy resolving `Tab` collisions between LSP and `Zeta2` (`U-03`, `INV-SURF-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TabArbitrationPolicy {
    #[default]
    LspFirst,
    Zeta2First,
    ExplicitOnly,
}

/// Exclusive owner for a `Tab` press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabOwner {
    LspMenu,
    Zeta2Prediction,
    EditorIndent,
}

/// Routes `Tab` to at most one owner per [`TabArbitrationPolicy`].
pub const fn resolve_tab(
    policy: TabArbitrationPolicy,
    lsp_open: bool,
    zeta2_active: bool,
) -> TabOwner {
    match policy {
        TabArbitrationPolicy::LspFirst => {
            if lsp_open {
                TabOwner::LspMenu
            } else if zeta2_active {
                TabOwner::Zeta2Prediction
            } else {
                TabOwner::EditorIndent
            }
        }
        TabArbitrationPolicy::Zeta2First => {
            if zeta2_active {
                TabOwner::Zeta2Prediction
            } else if lsp_open {
                TabOwner::LspMenu
            } else {
                TabOwner::EditorIndent
            }
        }
        TabArbitrationPolicy::ExplicitOnly => TabOwner::EditorIndent,
    }
}

/// Routes `Tab` inside `BulletOutliner` directly to `EditorIndent`, else delegates to [`resolve_tab`].
pub const fn resolve_outliner_tab(
    in_bullet_outliner: bool,
    policy: TabArbitrationPolicy,
    lsp_open: bool,
    zeta2_active: bool,
) -> TabOwner {
    if in_bullet_outliner {
        TabOwner::EditorIndent
    } else {
        resolve_tab(policy, lsp_open, zeta2_active)
    }
}

/// Keymap preset layered over `Cua` (`FF-176`).
///
/// Mutually exclusive with `Vim`/`Helix` modal keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum KeymapPreset {
    #[default]
    Cua,
    Sublime,
}

/// Tombstone removing a colliding default binding under a preset or user override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unbind {
    pub chord: String,
    pub mode: Option<KeymapMode>,
}

/// Guard blocking overrides of reserved safety chords (`ApprovalCard` `Esc`, `Alt+A`, `Shift+Esc`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SafetyCapsuleLock;

impl SafetyCapsuleLock {
    /// Returns `true` when `chord` matches a reserved safety chord that cannot be overridden.
    pub fn is_reserved_safety_chord(chord: &str) -> bool {
        let norm: String = chord
            .chars()
            .filter(|c| {
                !c.is_whitespace() && !c.is_control() && !is_invisible_or_bidi_overlay_char(*c)
            })
            .map(|c| c.to_ascii_lowercase())
            .collect();
        matches!(
            norm.as_str(),
            "esc" | "escape" | "alt+a" | "shift+esc" | "shift+escape"
        )
    }
}

/// Bounded 2-stroke chord tracker for `Cua`/`Sublime` keybindings (e.g. `Primary+K Primary+D`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingChord {
    pub first_stroke: Option<String>,
    pub started_ms: u64,
    pub timeout_ms: u64,
}

impl PendingChord {
    /// Creates an empty 2-stroke chord tracker with `timeout_ms`.
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            first_stroke: None,
            started_ms: 0,
            timeout_ms,
        }
    }

    /// Returns `true` when a pending first stroke has expired.
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        self.first_stroke.is_some() && now_ms.saturating_sub(self.started_ms) > self.timeout_ms
    }

    /// Clears the pending stroke.
    pub fn clear(&mut self) {
        self.first_stroke = None;
    }

    /// Feeds one key stroke; returns the combined 1- or 2-stroke chord string when resolved.
    pub fn feed(&mut self, stroke: &str, now_ms: u64, is_prefix: bool) -> Option<String> {
        if self.is_expired(now_ms) {
            self.clear();
        }
        if let Some(first) = self.first_stroke.take() {
            return Some(format!("{first} {stroke}"));
        }
        if is_prefix {
            self.first_stroke = Some(stroke.to_owned());
            self.started_ms = now_ms;
            return None;
        }
        Some(stroke.to_owned())
    }
}

/// Single root keystroke interceptor resolving `CUA`, `Vim`, and `Helix` chords.
#[derive(Debug, Clone)]
pub struct KeybindingResolver {
    rules: Vec<KeybindingRule>,
}

impl Default for KeybindingResolver {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl KeybindingResolver {
    /// Loads default Sharbh bindings (`Cmd+Alt+M`, `SPC w m`, `Shift+Esc`, `Ctrl+K`, `Ctrl+Space`).
    pub fn with_defaults() -> Self {
        Self {
            rules: vec![
                KeybindingRule {
                    chord: "Ctrl+Space".to_owned(),
                    mode: None,
                    when: None,
                    command_id: "lsp.complete".to_owned(),
                },
                KeybindingRule {
                    chord: "Cmd+Alt+M".to_owned(),
                    mode: Some(KeymapMode::Cua),
                    when: None,
                    command_id: "workspace.morph".to_owned(),
                },
                KeybindingRule {
                    chord: "SPC w m".to_owned(),
                    mode: Some(KeymapMode::Vim),
                    when: None,
                    command_id: "workspace.morph".to_owned(),
                },
                KeybindingRule {
                    chord: "SPC w m".to_owned(),
                    mode: Some(KeymapMode::Helix),
                    when: None,
                    command_id: "workspace.morph".to_owned(),
                },
                KeybindingRule {
                    chord: "Shift+Esc".to_owned(),
                    mode: None,
                    when: None,
                    command_id: "terminal.toggle_raw_lock".to_owned(),
                },
                KeybindingRule {
                    chord: "Ctrl+K".to_owned(),
                    mode: Some(KeymapMode::Cua),
                    when: None,
                    command_id: "palette.open".to_owned(),
                },
                KeybindingRule {
                    chord: "Shift+Tab".to_owned(),
                    mode: None,
                    when: Some(ContextKeyExpr::Flag("composer.focused".to_owned())),
                    command_id: "composer.cycle_safe_mode".to_owned(),
                },
                KeybindingRule {
                    chord: "F6".to_owned(),
                    mode: None,
                    when: None,
                    command_id: "focus.next_landmark".to_owned(),
                },
                KeybindingRule {
                    chord: "Shift+F6".to_owned(),
                    mode: None,
                    when: None,
                    command_id: "focus.prev_landmark".to_owned(),
                },
                KeybindingRule {
                    chord: "Primary+D".to_owned(),
                    mode: Some(KeymapMode::Cua),
                    when: None,
                    command_id: "editor.add_next_match".to_owned(),
                },
                KeybindingRule {
                    chord: "Primary+K Primary+D".to_owned(),
                    mode: Some(KeymapMode::Cua),
                    when: None,
                    command_id: "editor.skip_next_match".to_owned(),
                },
                KeybindingRule {
                    chord: "Primary+U".to_owned(),
                    mode: Some(KeymapMode::Cua),
                    when: None,
                    command_id: "editor.soft_undo".to_owned(),
                },
            ],
        }
    }

    /// Loads default bindings layered with `preset` (`KeymapPreset::Sublime` unbinds colliding `Ctrl+K`).
    pub fn with_preset(preset: KeymapPreset) -> Self {
        let mut resolver = Self::with_defaults();
        if preset == KeymapPreset::Sublime {
            // Remove default Linux/Windows `Ctrl+K` `palette.open` collision for `Primary+K` chords.
            resolver.apply_unbind(&Unbind {
                chord: "Ctrl+K".to_owned(),
                mode: Some(KeymapMode::Cua),
            });
            resolver.rules.push(KeybindingRule {
                chord: "Primary+I".to_owned(),
                mode: Some(KeymapMode::Cua),
                when: None,
                command_id: "editor.incremental_find".to_owned(),
            });
            resolver.rules.push(KeybindingRule {
                chord: "Primary+Shift+I".to_owned(),
                mode: Some(KeymapMode::Cua),
                when: None,
                command_id: "editor.inline_command".to_owned(),
            });
        }
        resolver
    }

    /// Applies an [`Unbind`] tombstone unless protected by [`SafetyCapsuleLock`].
    pub fn apply_unbind(&mut self, unbind: &Unbind) {
        if SafetyCapsuleLock::is_reserved_safety_chord(&unbind.chord) {
            return;
        }
        self.rules.retain(|r| {
            !(r.chord == unbind.chord && (unbind.mode.is_none() || r.mode == unbind.mode))
        });
    }

    /// Adds a user keybinding rule while rejecting reserved safety chord overrides.
    pub fn add_user_rule(&mut self, rule: KeybindingRule) -> Result<(), SurfaceError> {
        if rule.chord.trim().is_empty()
            || rule.chord.len() > MAX_KEYBINDING_FIELD_BYTES
            || rule
                .chord
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi_overlay_char(c))
        {
            return Err(SurfaceError::Platform(
                "invalid keybinding chord".to_owned(),
            ));
        }
        if rule.command_id.trim().is_empty()
            || rule.command_id.len() > MAX_KEYBINDING_FIELD_BYTES
            || rule
                .command_id
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi_overlay_char(c))
        {
            return Err(SurfaceError::Platform(
                "invalid keybinding command_id".to_owned(),
            ));
        }
        if SafetyCapsuleLock::is_reserved_safety_chord(&rule.chord) {
            return Err(SurfaceError::Platform(format!(
                "reserved safety chord cannot be overridden: {}",
                rule.chord
            )));
        }
        if self.rules.len() >= MAX_KEYBINDING_RULES {
            return Err(SurfaceError::Platform(format!(
                "keybinding rule limit exceeded ({MAX_KEYBINDING_RULES})"
            )));
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Resolves one key chord inside `mode` and active context flags.
    pub fn resolve(
        &self,
        chord: &str,
        mode: KeymapMode,
        active_flags: &BTreeSet<String>,
    ) -> Option<&str> {
        self.rules.iter().find_map(|rule| {
            let mode_ok = rule.mode.is_none() || rule.mode == Some(mode);
            let when_ok = rule
                .when
                .as_ref()
                .is_none_or(|expr| expr.eval(active_flags));
            (mode_ok && when_ok && rule.chord == chord).then_some(rule.command_id.as_str())
        })
    }
}

/// Automated paint and RSS budget enforced on every pane (`VER-SURF-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderBudget {
    pub max_renders_per_keystroke: u32,
    pub max_base_rss_bytes: u64,
    pub target_frame_time: Duration,
}

impl Default for RenderBudget {
    fn default() -> Self {
        Self {
            max_renders_per_keystroke: 1,
            max_base_rss_bytes: 250 * 1024 * 1024,
            target_frame_time: Duration::from_millis(8),
        }
    }
}

/// Per-pane render counter trait enforcing zero wasted redraws.
pub trait RenderGuard: Send + Sync {
    fn record_paint(&mut self, pane: PaneId, kind: PaneKind, damaged_area_px: u64);
    fn reset_counters(&mut self);
    fn assert_budget(&self, pane: PaneId, budget: &RenderBudget) -> Result<(), SurfaceError>;
}

/// Default in-memory [`RenderGuard`].
#[derive(Debug, Default)]
pub struct DefaultRenderGuard {
    counts: BTreeMap<PaneId, (PaneKind, u32, u64)>,
}

impl DefaultRenderGuard {
    /// Returns the recorded paint count for `pane` inside the current cycle.
    pub fn paint_count(&self, pane: PaneId) -> u32 {
        self.counts.get(&pane).map_or(0, |(_, count, _)| *count)
    }
}

impl RenderGuard for DefaultRenderGuard {
    fn record_paint(&mut self, pane: PaneId, kind: PaneKind, damaged_area_px: u64) {
        let entry = self.counts.entry(pane).or_insert((kind, 0, 0));
        entry.1 = entry.1.saturating_add(1);
        entry.2 = entry.2.saturating_add(damaged_area_px);
    }

    fn reset_counters(&mut self) {
        self.counts.clear();
    }

    fn assert_budget(&self, pane: PaneId, budget: &RenderBudget) -> Result<(), SurfaceError> {
        if let Some((_, count, _)) = self.counts.get(&pane)
            && *count > budget.max_renders_per_keystroke
        {
            return Err(SurfaceError::RenderBudgetExceeded {
                pane_id: pane.0,
                reason: format!(
                    "painted {count} times > max {}",
                    budget.max_renders_per_keystroke
                ),
            });
        }
        Ok(())
    }
}

/// Semantic accessibility block emitted to `AccessKit` (`INV-SURF-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11ySemanticBlock {
    pub id: u64,
    pub role: String,
    pub label: String,
    pub osc133_zone: Option<char>,
    pub osc7501_state: Option<String>,
    pub collapsed: bool,
}

/// Throttled `AccessKit` adapter (`10-15 Hz` streaming, `0 ms` focus/typing flush).
pub trait A11yAdapter: Send + Sync {
    fn min_commit_interval(&self) -> Duration;
    fn enqueue_semantic_block(&mut self, block: A11ySemanticBlock);
    fn flush_if_due(&mut self, now_ms: u64) -> bool;
    fn flush_focus_change(&mut self, node_id: u64);
}

/// Live-region politeness level for `AccessKit` (`FF-068`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveRegionPoliteness {
    Polite,
    Assertive,
}

/// Sanitized, sequence-numbered live-region announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRegionAnnouncement {
    pub seq: u64,
    pub politeness: LiveRegionPoliteness,
    pub message: String,
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

use crate::secret_compat::strip_unsafe_before_redact;

fn collapse_live_region_whitespace(redacted: &str) -> String {
    let mut out = String::with_capacity(redacted.len().min(MAX_LIVE_REGION_BYTES));
    let mut pending_space = false;
    for ch in redacted.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    let capped = truncate_utf8(&out, MAX_LIVE_REGION_BYTES).trim_end();
    capped.to_owned()
}

/// Budget enforced by [`ThrottledA11yAdapter::evaluate_latency_gate`] (`INV-SURF-12`, `DEF-005`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A11yLatencyBudget {
    pub min_interval_ms: u64,
    pub max_interval_ms: u64,
    pub max_interactive_flush_us: u64,
    pub min_stream_batches: u64,
    pub require_immediate_focus: bool,
}

impl Default for A11yLatencyBudget {
    fn default() -> Self {
        Self {
            min_interval_ms: A11Y_MIN_INTERVAL_MS,
            max_interval_ms: A11Y_MAX_INTERVAL_MS,
            max_interactive_flush_us: A11Y_MAX_INTERACTIVE_FLUSH_US,
            min_stream_batches: 1,
            require_immediate_focus: true,
        }
    }
}

/// Evaluation report emitted by [`ThrottledA11yAdapter::evaluate_latency_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A11yLatencyReport {
    pub min_commit_interval_ms: u64,
    pub observed_min_interval_ms: Option<u64>,
    pub observed_max_interval_ms: Option<u64>,
    pub observed_stream_hz: f64,
    pub flushed_batches: u64,
    pub dropped_stream_blocks: u64,
    pub immediate_focus_flushes: u64,
    pub immediate_live_flushes: u64,
    pub max_interactive_flush_us: u64,
    pub passed: bool,
    pub failure_reason: Option<String>,
}

/// Default coalescing `AccessKit` adapter (`INV-SURF-12`, `VER-SURF-06`).
#[derive(Debug)]
pub struct ThrottledA11yAdapter {
    min_interval_ms: u64,
    first_flush_ms: Option<u64>,
    last_flush_ms: Option<u64>,
    observed_min_interval_ms: Option<u64>,
    observed_max_interval_ms: Option<u64>,
    dropped_stream_blocks: u64,
    max_interactive_flush_us: u64,
    pending: VecDeque<A11ySemanticBlock>,
    live_announcements: VecDeque<LiveRegionAnnouncement>,
    next_live_seq: u64,
    secret_matcher: LinearSecretMatcher,
    pub flushed_batches: u64,
    pub immediate_focus_flushes: u64,
    pub immediate_live_flushes: u64,
}

impl Default for ThrottledA11yAdapter {
    fn default() -> Self {
        Self::new(80) // 12.5 Hz inside the normative 66..=100 ms range.
    }
}

impl ThrottledA11yAdapter {
    /// Creates an adapter clamped inside the normative `66..=100 ms` range.
    pub fn new(interval_ms: u64) -> Self {
        Self {
            min_interval_ms: interval_ms.clamp(A11Y_MIN_INTERVAL_MS, A11Y_MAX_INTERVAL_MS),
            first_flush_ms: None,
            last_flush_ms: None,
            observed_min_interval_ms: None,
            observed_max_interval_ms: None,
            dropped_stream_blocks: 0,
            max_interactive_flush_us: 0,
            pending: VecDeque::new(),
            live_announcements: VecDeque::new(),
            next_live_seq: 1,
            secret_matcher: LinearSecretMatcher::new(),
            flushed_batches: 0,
            immediate_focus_flushes: 0,
            immediate_live_flushes: 0,
        }
    }

    /// Records the observed wall-clock duration in microseconds for an interactive flush.
    pub fn record_interactive_flush_us(&mut self, elapsed_us: u64) {
        if elapsed_us > self.max_interactive_flush_us {
            self.max_interactive_flush_us = elapsed_us;
        }
    }

    /// Evaluates streaming cadence and interactive flush latency against `budget`.
    pub fn evaluate_latency_gate(&self, budget: &A11yLatencyBudget) -> A11yLatencyReport {
        let observed_stream_hz = match (self.first_flush_ms, self.last_flush_ms) {
            (Some(first), Some(last)) if self.flushed_batches >= 2 => {
                let span_ms = last.saturating_sub(first);
                if span_ms > 0 {
                    ((self.flushed_batches - 1) as f64) * 1_000.0 / (span_ms as f64)
                } else {
                    f64::INFINITY
                }
            }
            _ => 0.0,
        };

        let failure_reason = if self.min_interval_ms < budget.min_interval_ms
            || self.min_interval_ms > budget.max_interval_ms
        {
            Some(format!(
                "min_interval_ms={} outside {}..={}",
                self.min_interval_ms, budget.min_interval_ms, budget.max_interval_ms
            ))
        } else if self.flushed_batches < budget.min_stream_batches {
            Some(format!(
                "flushed_batches={} below required {}",
                self.flushed_batches, budget.min_stream_batches
            ))
        } else if let Some(min_obs) = self.observed_min_interval_ms
            && min_obs < budget.min_interval_ms
        {
            Some(format!(
                "observed_min_interval_ms={min_obs} below {}",
                budget.min_interval_ms
            ))
        } else if observed_stream_hz > A11Y_MAX_STREAM_HZ {
            Some(format!(
                "observed_stream_hz={observed_stream_hz:.2} exceeds {A11Y_MAX_STREAM_HZ:.2}"
            ))
        } else if self.flushed_batches >= 2 && observed_stream_hz < A11Y_MIN_STREAM_HZ {
            Some(format!(
                "observed_stream_hz={observed_stream_hz:.2} below {A11Y_MIN_STREAM_HZ:.2}"
            ))
        } else if budget.require_immediate_focus && self.immediate_focus_flushes == 0 {
            Some("missing immediate focus flush".to_owned())
        } else if self.max_interactive_flush_us > budget.max_interactive_flush_us {
            Some(format!(
                "max_interactive_flush_us={} exceeds {}",
                self.max_interactive_flush_us, budget.max_interactive_flush_us
            ))
        } else {
            None
        };

        A11yLatencyReport {
            min_commit_interval_ms: self.min_interval_ms,
            observed_min_interval_ms: self.observed_min_interval_ms,
            observed_max_interval_ms: self.observed_max_interval_ms,
            observed_stream_hz: if observed_stream_hz.is_finite() {
                observed_stream_hz
            } else {
                0.0
            },
            flushed_batches: self.flushed_batches,
            dropped_stream_blocks: self.dropped_stream_blocks,
            immediate_focus_flushes: self.immediate_focus_flushes,
            immediate_live_flushes: self.immediate_live_flushes,
            max_interactive_flush_us: self.max_interactive_flush_us,
            passed: failure_reason.is_none(),
            failure_reason,
        }
    }

    /// Sanitizes and queues a live-region announcement.
    ///
    /// Caps raw input, removes ANSI, C1, control, bidi, and invisible characters, and then redacts secrets.
    /// Collapses whitespace and caps output at [`MAX_LIVE_REGION_BYTES`].
    /// Assertive messages increment `immediate_live_flushes` and leave `immediate_focus_flushes` unchanged.
    pub fn announce_live_region(
        &mut self,
        politeness: LiveRegionPoliteness,
        raw: &str,
    ) -> Option<u64> {
        let bounded_raw = truncate_utf8(raw, MAX_LIVE_REGION_RAW_BYTES);
        let stripped = strip_unsafe_before_redact(bounded_raw);
        let (redacted, _) = self.secret_matcher.redact(&stripped);
        let mut message = collapse_live_region_whitespace(&redacted);
        if matches!(
            self.secret_matcher.scan(message.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            message = self.secret_matcher.redact(&message).0;
        }
        if message.is_empty() {
            return None;
        }
        let seq = self.next_live_seq;
        self.next_live_seq = self.next_live_seq.saturating_add(1);
        if self.live_announcements.len() >= MAX_LIVE_ANNOUNCEMENTS {
            let _ = self.live_announcements.pop_front();
        }
        self.live_announcements.push_back(LiveRegionAnnouncement {
            seq,
            politeness,
            message,
        });
        if politeness == LiveRegionPoliteness::Assertive {
            self.immediate_live_flushes = self.immediate_live_flushes.saturating_add(1);
        }
        Some(seq)
    }

    /// Returns buffered live-region announcements in arrival order.
    pub fn live_announcements(&self) -> &VecDeque<LiveRegionAnnouncement> {
        &self.live_announcements
    }

    /// Drains and returns all buffered live-region announcements in arrival order.
    pub fn drain_live_announcements(&mut self) -> Vec<LiveRegionAnnouncement> {
        self.live_announcements.drain(..).collect()
    }
    fn sanitize_field(&self, raw: &str) -> String {
        let bounded = truncate_utf8(raw, MAX_LIVE_REGION_RAW_BYTES);
        let stripped = strip_unsafe_before_redact(bounded);
        let (redacted, _) = self.secret_matcher.redact(&stripped);
        let mut cleaned = collapse_live_region_whitespace(&redacted);
        if matches!(
            self.secret_matcher.scan(cleaned.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            cleaned = self.secret_matcher.redact(&cleaned).0;
        }
        cleaned
    }
}

impl A11yAdapter for ThrottledA11yAdapter {
    fn min_commit_interval(&self) -> Duration {
        Duration::from_millis(self.min_interval_ms)
    }

    fn enqueue_semantic_block(&mut self, mut block: A11ySemanticBlock) {
        block.role = self.sanitize_field(&block.role);
        block.label = self.sanitize_field(&block.label);
        block.osc7501_state = block
            .osc7501_state
            .as_deref()
            .map(|s| self.sanitize_field(s));
        if self.pending.len() >= MAX_PENDING_A11Y_BLOCKS {
            let _ = self.pending.pop_front();
            self.dropped_stream_blocks = self.dropped_stream_blocks.saturating_add(1);
        }
        self.pending.push_back(block);
    }

    fn flush_if_due(&mut self, now_ms: u64) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let due = match self.last_flush_ms {
            None => true,
            Some(prev) => now_ms.saturating_sub(prev) >= self.min_interval_ms,
        };
        if due {
            if let Some(prev) = self.last_flush_ms {
                let delta = now_ms.saturating_sub(prev);
                self.observed_min_interval_ms = Some(
                    self.observed_min_interval_ms
                        .map_or(delta, |cur| cur.min(delta)),
                );
                self.observed_max_interval_ms = Some(
                    self.observed_max_interval_ms
                        .map_or(delta, |cur| cur.max(delta)),
                );
            } else {
                self.first_flush_ms = Some(now_ms);
            }
            self.pending.clear();
            self.last_flush_ms = Some(now_ms);
            self.flushed_batches = self.flushed_batches.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn flush_focus_change(&mut self, _node_id: u64) {
        self.immediate_focus_flushes = self.immediate_focus_flushes.saturating_add(1);
    }
}

/// Demand-driven 4-tier frame pacing clock (`design/morph.md`, `prangri/design/renderer.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacingTier {
    InteractiveNative { refresh_mhz: u32 },
    BackgroundStream15Hz,
    TvWallboard2Hz,
    Dormant0Hz,
}

impl PacingTier {
    /// Returns the nominal refresh rate in Hz for this pacing tier.
    pub const fn target_hz(self) -> u32 {
        match self {
            Self::InteractiveNative { refresh_mhz } => {
                let eff = if refresh_mhz == 0 {
                    60_000
                } else {
                    refresh_mhz
                };
                let hz = eff / 1_000;
                if hz == 0 { 1 } else { hz }
            }
            Self::BackgroundStream15Hz => 15,
            Self::TvWallboard2Hz => 2,
            Self::Dormant0Hz => 0,
        }
    }

    /// Returns the minimum interval between frames in microseconds (`None` when dormant).
    pub const fn frame_interval_us(self) -> Option<u64> {
        match self {
            Self::InteractiveNative { refresh_mhz } => {
                let eff = if refresh_mhz == 0 {
                    60_000
                } else {
                    refresh_mhz
                };
                let us = 1_000_000_000u64 / (eff as u64);
                Some(if us == 0 { 1 } else { us })
            }
            Self::BackgroundStream15Hz => Some(66_667),
            Self::TvWallboard2Hz => Some(500_000),
            Self::Dormant0Hz => None,
        }
    }
}

/// Event-driven adaptive frame pacer enforcing native interactive / `15 Hz` / `2 Hz` / `0 Hz` tiers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdaptiveFramePacer {
    last_wake_us: Option<u64>,
    pub wake_count: u64,
}

impl AdaptiveFramePacer {
    /// Creates a new pacer with no prior wake timestamp.
    pub const fn new() -> Self {
        Self {
            last_wake_us: None,
            wake_count: 0,
        }
    }

    /// Resolves the active [`PacingTier`] using `120_000 mHz` as default interactive rate.
    pub const fn resolve_tier(
        dormant: bool,
        kiosk_tv: bool,
        interactive: bool,
        background_stream: bool,
    ) -> PacingTier {
        Self::resolve_tier_native(dormant, kiosk_tv, interactive, background_stream, 120_000)
    }

    /// Resolves the active [`PacingTier`] with display-native `refresh_mhz` (millihertz).
    pub const fn resolve_tier_native(
        dormant: bool,
        kiosk_tv: bool,
        interactive: bool,
        background_stream: bool,
        refresh_mhz: u32,
    ) -> PacingTier {
        if dormant {
            PacingTier::Dormant0Hz
        } else if kiosk_tv {
            PacingTier::TvWallboard2Hz
        } else if interactive {
            PacingTier::InteractiveNative { refresh_mhz }
        } else if background_stream {
            PacingTier::BackgroundStream15Hz
        } else {
            PacingTier::Dormant0Hz
        }
    }

    /// Returns `true` when `now_us` meets the minimum cadence interval for `tier`.
    pub fn should_wake(&mut self, now_us: u64, tier: PacingTier) -> bool {
        let Some(interval_us) = tier.frame_interval_us() else {
            return false;
        };
        let due = match self.last_wake_us {
            None => true,
            Some(prev) => now_us.saturating_sub(prev) >= interval_us,
        };
        if due {
            self.last_wake_us = Some(now_us);
            self.wake_count = self.wake_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Resets wake history and counters.
    pub fn reset(&mut self) {
        self.last_wake_us = None;
        self.wake_count = 0;
    }
}

/// Typed command sent from a UI host into `srx-kit` across the `StranglerSeam`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIntent {
    MorphWorkspace,
    OpenOverlay(OverlayKind),
    DismissTopOverlay,
    SetDiffScope(DiffScopeMode),
    SwitchKeymap(KeymapMode),
    TvNavigate(DpadDir),
    CycleFocusLandmark { reverse: bool },
    ReportGpuReset { now_sec: u64 },
    ForceWebCanvas2d,
}

impl UiIntent {
    /// Returns `true` for intents that TV kiosks forbid (`INV-SURF-10`).
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::MorphWorkspace
                | Self::OpenOverlay(_)
                | Self::SetDiffScope(_)
                | Self::SwitchKeymap(_)
                | Self::CycleFocusLandmark { .. }
                | Self::ForceWebCanvas2d
        )
    }
}

/// Outcome after a host shell applies a [`UiIntent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentEffect {
    WorkspaceMorphed(WorkspaceMode),
    OverlayOpened {
        depth: usize,
        webview_occluded: bool,
    },
    OverlayDismissed(Option<OverlayKind>),
    DiffScopeChanged(DiffScopeMode),
    KeymapSwitched(KeymapMode),
    TvFocusMoved(Option<u64>),
    LandmarkFocused(Option<PartRegion>),
    GpuBreakerState {
        tripped: bool,
    },
    WebFallbackForced(WebRenderBackend),
}

/// Spacing profile switching between `ThreadFirst` cards and compact `IdeFull` chrome.
#[deprecated(note = "use srx_kit::density::UiDensity")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DensityProfile {
    Spacious,
    Compact,
}

#[allow(deprecated)]
impl DensityProfile {
    /// Maps a [`WorkspaceMode`] onto its canonical density profile.
    #[must_use]
    pub const fn for_mode(mode: WorkspaceMode) -> Self {
        match mode {
            WorkspaceMode::ThreadFirst => Self::Spacious,
            WorkspaceMode::IdeFull => Self::Compact,
        }
    }

    /// Card inner padding aligned to the 4 px grid.
    #[must_use]
    pub const fn card_pad_px(self) -> f32 {
        match self {
            Self::Spacious => 12.0,
            Self::Compact => 8.0,
        }
    }

    /// Vertical gap between sibling sections aligned to the 4 px grid.
    #[must_use]
    pub const fn section_gap_px(self) -> f32 {
        match self {
            Self::Spacious => 12.0,
            Self::Compact => 8.0,
        }
    }
}

#[cfg(test)]
mod overlay_phase8_tests {
    use super::*;

    #[test]
    fn overlay_dispatcher_dismiss_and_pop_protected_preserve_esc_guard() {
        let mut disp = OverlayDispatcher::new();
        assert_eq!(disp.top(), None);
        assert!(!disp.contains(OverlayKind::ApprovalCard));
        assert!(!disp.dismiss(OverlayKind::Modal));

        disp.push(OverlayKind::Modal);
        disp.push(OverlayKind::ApprovalCard);
        assert_eq!(disp.top(), Some(OverlayKind::ApprovalCard));
        assert!(disp.contains(OverlayKind::ApprovalCard));
        assert!(disp.contains(OverlayKind::Modal));

        // Esc cannot dismiss ApprovalCard or reach behind it.
        assert_eq!(disp.handle_escape(), None);
        assert_eq!(disp.len(), 2);

        // Explicit dismiss removes targeted overlay without bypassing Esc rule.
        assert!(disp.dismiss(OverlayKind::Modal));
        assert!(!disp.contains(OverlayKind::Modal));
        assert_eq!(disp.top(), Some(OverlayKind::ApprovalCard));

        // Explicit pop_protected closes the active ApprovalCard.
        assert_eq!(disp.pop_protected(), Some(OverlayKind::ApprovalCard));
        assert!(disp.is_empty());
    }

    #[test]
    fn shift_tab_requires_composer_focus_and_outliner_owns_tab() {
        let resolver = KeybindingResolver::with_defaults();
        let empty = BTreeSet::new();
        assert_eq!(
            resolver.resolve("Shift+Tab", KeymapMode::Cua, &empty),
            None,
            "Shift+Tab must not cycle safe mode when composer is unfocused"
        );
        let mut focused = BTreeSet::new();
        focused.insert("composer.focused".to_owned());
        assert_eq!(
            resolver.resolve("Shift+Tab", KeymapMode::Cua, &focused),
            Some("composer.cycle_safe_mode")
        );
        assert_eq!(
            resolve_outliner_tab(true, TabArbitrationPolicy::LspFirst, true, true),
            TabOwner::EditorIndent
        );
        assert_eq!(
            resolve_outliner_tab(false, TabArbitrationPolicy::LspFirst, true, false),
            TabOwner::LspMenu
        );
    }

    #[test]
    fn safety_chord_blocks_whitespace_and_invisible_obfuscation() {
        for chord in [
            "Alt\t+A",
            "Esc\u{200B}",
            "Shift+Esc\u{E0061}",
            "\u{202E}escape",
            "Alt\n+\rA",
        ] {
            assert!(SafetyCapsuleLock::is_reserved_safety_chord(chord));
        }
        assert!(!SafetyCapsuleLock::is_reserved_safety_chord("Primary+K"));
    }

    #[test]
    fn add_user_rule_validates_fields_and_enforces_rule_cap() {
        let mut resolver = KeybindingResolver::default();
        let bad_chord = KeybindingRule {
            chord: "Primary+\u{E0061}K".to_owned(),
            mode: Some(KeymapMode::Cua),
            when: None,
            command_id: "editor.copy".to_owned(),
        };
        assert!(resolver.add_user_rule(bad_chord).is_err());

        let bad_cmd = KeybindingRule {
            chord: "Primary+J".to_owned(),
            mode: Some(KeymapMode::Cua),
            when: None,
            command_id: "editor.\x1b[31mcopy".to_owned(),
        };
        assert!(resolver.add_user_rule(bad_cmd).is_err());

        let mut bounded = KeybindingResolver::default();
        let remaining = MAX_KEYBINDING_RULES.saturating_sub(bounded.rules.len());
        for idx in 0..remaining {
            let ok = bounded.add_user_rule(KeybindingRule {
                chord: format!("Primary+F{idx}"),
                mode: None,
                when: None,
                command_id: format!("cmd.{idx}"),
            });
            assert!(ok.is_ok());
        }
        let overflow = bounded.add_user_rule(KeybindingRule {
            chord: "Primary+Overflow".to_owned(),
            mode: None,
            when: None,
            command_id: "cmd.overflow".to_owned(),
        });
        assert!(overflow.is_err());
    }

    #[test]
    fn frame_interval_us_never_returns_zero_for_extreme_refresh_rates() {
        let extreme = PacingTier::InteractiveNative {
            refresh_mhz: u32::MAX,
        };
        assert_eq!(extreme.frame_interval_us(), Some(1));
        let std120 = PacingTier::InteractiveNative {
            refresh_mhz: 120_000,
        };
        assert_eq!(std120.frame_interval_us(), Some(8_333));
    }
}
