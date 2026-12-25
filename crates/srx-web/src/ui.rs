//! Pure-Rust HTML + CSS workspace UI for `app.sharbh.dev` and loopback `srx web serve`.
//!
//! Ships `0 B` JavaScript, zero inline `style=""` attributes, zero cookies, auto dark/light mode,
//! and all 10 symmetric Sharbh Trinity families + High Contrast sourced directly from `srx-icons`.

use crate::daemon::{DaemonSnapshot, sanitize_terminal_output};
use crate::highlight::highlight_line;
use crate::market::MarketCatalogPage;
use crate::security::{WebAuditEvent, WebSessionSummary};
use crate::workspace::{
    DiffLineKind, WorkspaceDiffView, WorkspaceEntry, WorkspaceFileView, WorkspacePlanBoard,
    WorkspaceSearchHit, parent_rel_dir,
};
use srx_icons::theme::{Rgba8, ThemeId, ThemePolarity, spec_for};
use srx_icons::{FileTint, OpticalSize, resolve_file_icon};
use srx_kit::tv::{TV_OVERSCAN_PERCENT, TvFocusProfile, TvSanitizedView, canonical_wallboard_grid};
use srx_kit::{
    AirgapSurfaceView, DiffHunkRisk, MeshBannerState, ProximitySurfaceView, classify_hunk_risk,
    format_ambient_usage_badge,
};
use srx_policy::PolicyDecision;
use srx_proto::{
    EgressTier, GateStatus, HostRadioAdvisory, SessionReadResp, WorktreeCardState, WorktreeDiffResp,
};

/// Canonical 11-family Trinity registry: `(slug, display_name, dark_id, light_id)`.
pub const TRINITY_FAMILIES: &[(&str, &str, ThemeId, ThemeId)] = &[
    (
        "sharbh",
        "Sharbh",
        ThemeId::SharbhDark,
        ThemeId::SharbhLight,
    ),
    ("patra", "Patra", ThemeId::PatraDark, ThemeId::PatraLight),
    (
        "sandhya",
        "Sandhya",
        ThemeId::SandhyaDark,
        ThemeId::SandhyaLight,
    ),
    (
        "shunya",
        "Shunya",
        ThemeId::ShunyaDark,
        ThemeId::ShunyaLight,
    ),
    ("sutra", "Sutra", ThemeId::SutraDark, ThemeId::SutraLight),
    (
        "aranya",
        "Aranya",
        ThemeId::AranyaDark,
        ThemeId::AranyaLight,
    ),
    (
        "nalanda",
        "Nalanda",
        ThemeId::NalandaDark,
        ThemeId::NalandaLight,
    ),
    (
        "yantra",
        "Yantra",
        ThemeId::YantraDark,
        ThemeId::YantraLight,
    ),
    (
        "shulni",
        "Shulni",
        ThemeId::ShulniDark,
        ThemeId::ShulniLight,
    ),
    (
        "prangri",
        "Prangri",
        ThemeId::PrangriDark,
        ThemeId::PrangriLight,
    ),
    ("hc", "HC", ThemeId::HcDark, ThemeId::HcLight),
];

/// Sticky form state for the live Cedar policy evaluator panel.
#[derive(Debug, Clone)]
pub struct PolicyProbeInput {
    pub action: String,
    pub resource_id: String,
    pub autonomy: String,
    pub sandbox: String,
    pub tainted: bool,
    pub human_approved: bool,
}

impl Default for PolicyProbeInput {
    fn default() -> Self {
        Self {
            action: "ReadFile".to_owned(),
            resource_id: ".git/config".to_owned(),
            autonomy: "PairXp".to_owned(),
            sandbox: "Tier2OsSandbox".to_owned(),
            tainted: false,
            human_approved: false,
        }
    }
}

/// Complete view state rendered on the authenticated workspace page.
pub struct WorkspaceView<'a> {
    pub egress: EgressTier,
    pub session: &'a WebSessionSummary,
    pub active_sessions: usize,
    pub workspace_label: &'a str,
    pub current_dir: &'a str,
    pub entries: &'a [WorkspaceEntry],
    pub open_file: Option<&'a WorkspaceFileView>,
    pub highlight_line: Option<usize>,
    pub diff_view: Option<&'a WorkspaceDiffView>,
    pub search_query: &'a str,
    pub search_scope_dir: bool,
    pub search_hits: &'a [WorkspaceSearchHit],
    pub plan_board: &'a WorkspacePlanBoard,
    pub daemon: &'a DaemonSnapshot,
    pub active_session_output: Option<&'a SessionReadResp>,
    pub worktree_diff: Option<&'a WorktreeDiffResp>,
    pub audit_events: &'a [WebAuditEvent],
    pub probe_form: &'a PolicyProbeInput,
    pub decision: Option<(&'a str, &'a PolicyDecision)>,
    pub minted_invite: Option<(&'a str, i64)>,
    pub notice: Option<(&'a str, &'a str)>,
}

/// Sanitized read-only view rendered on the 10-foot `?mode=tv` wallboard (`VER-SURF-50`).
pub struct TvWallboardView<'a> {
    pub egress: EgressTier,
    pub workspace_label: &'a str,
    pub active_sessions: usize,
    pub plan_board: &'a WorkspacePlanBoard,
    pub daemon: &'a DaemonSnapshot,
    pub disconnected_secs: u64,
    pub refresh_secs: Option<u16>,
    pub focus_tile: u64,
    pub oled_minute_tick: u64,
}

const BASE_APP_CSS: &str = r#"/* Sharbh Web Workspace (app.sharbh.dev) — 0 B JS · COOP/COEP · Strict CSP */
:root {
  color-scheme: light dark;
  --bg: #07080B; --panel: #101218; --elev: #171A23; --term-bg: #080A0F; --border: rgba(255,255,255,0.09);
  --border-hi: rgba(212,173,132,0.48); --ink: #F5F5F7; --prose: #B2B4BE; --muted: #7C808D;
  --accent: #D4AD84; --accent-hi: #E6C7A3; --cta-bg: #F5F5F7; --cta-ink: #07080B;
  --ok: #30D158; --ok-soft: rgba(48,209,88,0.13);
  --warn: #E6C7A3; --warn-soft: rgba(230,199,163,0.13);
  --bad: #FF453A; --bad-soft: rgba(255,69,58,0.13);
  --info: #38BDF8; --info-soft: rgba(56,189,248,0.13);
  --shadow-card: 0 1px 0 rgba(255,255,255,0.04) inset, 0 12px 32px rgba(0,0,0,0.32);
  --font-sans: "SF Pro Display", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
  --font-mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: light) {
  :root:has(#mode-auto:checked) {
    color-scheme: light;
    --bg: #F4F5F7; --panel: #FFFFFF; --elev: #F8F9FB; --term-bg: #111319; --border: rgba(0,0,0,0.09);
    --border-hi: rgba(138,102,66,0.45); --ink: #14151A; --prose: #42454E; --muted: #6C707B;
    --accent: #8A6642; --accent-hi: #6E4F30; --cta-bg: #14151A; --cta-ink: #FFFFFF;
    --ok: #1D8348; --ok-soft: rgba(29,131,72,0.10);
    --warn: #8A6642; --warn-soft: rgba(138,102,66,0.10);
    --bad: #D70015; --bad-soft: rgba(215,0,21,0.09);
    --info: #0066CC; --info-soft: rgba(0,102,204,0.10);
    --shadow-card: 0 1px 0 rgba(255,255,255,0.9) inset, 0 8px 24px rgba(15,23,42,0.06);
  }
}
:root:has(#mode-night:checked) { color-scheme: dark; }
:root:has(#mode-day:checked) {
  color-scheme: light;
  --bg: #F4F5F7; --panel: #FFFFFF; --elev: #F8F9FB; --term-bg: #111319; --border: rgba(0,0,0,0.09);
  --border-hi: rgba(138,102,66,0.45); --ink: #14151A; --prose: #42454E; --muted: #6C707B;
  --accent: #8A6642; --accent-hi: #6E4F30; --cta-bg: #14151A; --cta-ink: #FFFFFF;
  --ok: #1D8348; --ok-soft: rgba(29,131,72,0.10);
  --warn: #8A6642; --warn-soft: rgba(138,102,66,0.10);
  --bad: #D70015; --bad-soft: rgba(215,0,21,0.09);
  --info: #0066CC; --info-soft: rgba(0,102,204,0.10);
  --shadow-card: 0 1px 0 rgba(255,255,255,0.9) inset, 0 8px 24px rgba(15,23,42,0.06);
}
*, *::before, *::after { box-sizing: border-box; }
html { scroll-padding-top: 72px; }
[id] { scroll-margin-top: 72px; }
body {
  margin: 0; min-height: 100vh;
  background: radial-gradient(960px 420px at 50% -180px, rgba(212,173,132,0.10), transparent 70%), var(--bg);
  color: var(--ink);
  font-family: var(--font-sans); line-height: 1.5; -webkit-font-smoothing: antialiased;
}
.sr-only {
  position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0;
  overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0;
}
.site-header {
  position: sticky; top: 0; z-index: 40; border-bottom: 1px solid var(--border);
  background: rgba(16,18,24,0.88); -webkit-backdrop-filter: blur(18px); backdrop-filter: blur(18px);
}
:root:has(#mode-day:checked) .site-header { background: rgba(255,255,255,0.90); }
@media (prefers-color-scheme: light) {
  :root:has(#mode-auto:checked) .site-header { background: rgba(255,255,255,0.90); }
}
.header-inner, .wrap { max-width: 1440px; margin: 0 auto; padding: 0 20px; }
.header-inner { display: flex; align-items: center; justify-content: space-between; min-height: 52px; gap: 0.75rem; flex-wrap: wrap; }
.brand { display: inline-flex; align-items: center; gap: 0.55rem; font-weight: 800; letter-spacing: 0.08em; font-size: 0.86rem; color: var(--ink); text-decoration: none; }
.brand-mark { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; border-radius: 7px; background: var(--accent); color: #07080B; font-family: var(--font-mono); font-size: 0.7rem; font-weight: 900; letter-spacing: 0; }
.badge {
  display: inline-flex; align-items: center; gap: 0.32rem; padding: 0.16rem 0.56rem;
  border-radius: 999px; border: 1px solid var(--border); background: var(--elev);
  font-family: var(--font-mono); font-size: 0.7rem; font-weight: 700; color: var(--prose); white-space: nowrap;
}
.badge-ok { border-color: rgba(48,209,88,0.42); background: var(--ok-soft); color: var(--ok); }
.badge-warn { border-color: rgba(230,199,163,0.42); background: var(--warn-soft); color: var(--warn); }
.badge-bad { border-color: rgba(255,69,58,0.42); background: var(--bad-soft); color: var(--bad); }
.badge-info { border-color: rgba(56,189,248,0.42); background: var(--info-soft); color: var(--info); }
.mode-switch {
  display: inline-flex; align-items: center; gap: 2px; height: 30px; padding: 2px;
  border-radius: 999px; border: 1px solid var(--border); background: var(--elev);
}
.mode-opt {
  display: inline-flex; align-items: center; justify-content: center; height: 24px; padding: 0 0.6rem;
  border-radius: 999px; font-size: 0.74rem; font-weight: 650; color: var(--muted); cursor: pointer;
  transition: background-color 140ms ease, color 140ms ease;
}
:root:has(#mode-day:checked) .mode-opt[for="mode-day"],
:root:has(#mode-auto:checked) .mode-opt[for="mode-auto"],
:root:has(#mode-night:checked) .mode-opt[for="mode-night"] { background: var(--cta-bg); color: var(--cta-ink); }
.fam-bar { display: flex; flex-wrap: wrap; gap: 0.32rem; margin: 0.65rem 0 1rem; align-items: center; }
.fam-pill {
  display: inline-flex; align-items: center; gap: 0.32rem; padding: 0.22rem 0.6rem;
  border-radius: 999px; border: 1px solid var(--border); background: var(--panel);
  color: var(--muted); font-size: 0.72rem; font-weight: 640; cursor: pointer;
  transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
}
.fam-pill:hover { border-color: var(--border-hi); color: var(--ink); }
.fam-dot { width: 9px; height: 9px; border-radius: 50%; flex-shrink: 0; border: 1px solid rgba(148,163,184,0.45); }
.fam-dot--sharbh { background: linear-gradient(135deg, #07080B 50%, #D4AD84 50%); }
.wrap { padding: 1.15rem 20px 3.5rem; }
.hero { margin-bottom: 1rem; }
.hero-pair { max-width: 960px; margin: 2.2rem auto 1.4rem; text-align: center; }
.hero-pair h1 { font-size: clamp(2rem, 4vw, 2.9rem); letter-spacing: -0.035em; margin: 0.6rem 0 0.55rem; line-height: 1.08; }
.hero-pair p { max-width: 620px; margin: 0 auto 0.85rem; }
.hero-pair .pills { justify-content: center; }
.pair-shell { max-width: 960px; margin: 0 auto; }
.ws-topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 0.85rem; flex-wrap: wrap;
  padding: 0.65rem 0.95rem; border-radius: 12px; border: 1px solid var(--border);
  background: var(--panel); box-shadow: var(--shadow-card); margin-bottom: 0.75rem;
}
.ws-topbar-left { display: flex; flex-direction: column; gap: 0.35rem; min-width: 0; }
.ws-topbar h1 { font-size: 1.12rem; letter-spacing: -0.02em; margin: 0; line-height: 1.2; }
.ws-topbar-actions { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.ws-topbar-actions form { margin: 0; }
.skip-link {
  position: absolute; left: -9999px; top: 0.5rem; z-index: 90;
  padding: 0.45rem 0.9rem; border-radius: 999px;
  background: var(--cta-bg); color: var(--cta-ink); border: 2px solid var(--accent);
  font-size: 0.8rem; font-weight: 700; text-decoration: none;
}
.skip-link:focus-visible { left: 0.75rem; outline: none; }
.ws-kbd-drawer { position: relative; }
.ws-kbd-drawer summary { list-style: none; }
.ws-kbd-drawer summary::-webkit-details-marker { display: none; }
.ws-kbd-pop {
  position: absolute; right: 0; top: calc(100% + 0.4rem); z-index: 60;
  min-width: 240px; padding: 0.75rem 0.9rem; border-radius: 12px;
  border: 1px solid var(--border-hi); background: var(--panel); box-shadow: var(--shadow-card);
}
h1 { font-size: clamp(1.65rem, 3.2vw, 2.25rem); letter-spacing: -0.03em; margin: 0.35rem 0 0.45rem; line-height: 1.12; }
h2 { font-size: 1.02rem; margin: 0 0 0.5rem; letter-spacing: -0.015em; display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }
h3 { font-size: 0.88rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 0 0 0.45rem; display: flex; align-items: center; gap: 0.38rem; flex-wrap: wrap; }
h4 { font-size: 0.84rem; margin: 0 0 0.4rem; display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; }
p { margin: 0 0 0.65rem; color: var(--prose); font-size: 0.9rem; }
.grid { display: grid; gap: 0.9rem; grid-template-columns: 1fr; }
@media (min-width: 860px) { .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.ws-grid { display: grid; gap: 0.9rem; grid-template-columns: minmax(0, 1fr); margin-bottom: 0.9rem; align-items: start; }
@media (min-width: 960px) { .ws-grid { grid-template-columns: 280px minmax(0, 1fr); } }
.ws-main-col { display: flex; flex-direction: column; gap: 0.9rem; min-width: 0; }
.card {
  container-type: inline-size;
  background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 1rem 1.15rem;
  box-shadow: var(--shadow-card);
}
.card-hi { border-color: var(--border-hi); }
.card-spacer { margin-top: 0.9rem; }
.term-deck {
  background: var(--term-bg); border: 1px solid var(--border-hi); border-radius: 14px;
  overflow: hidden; box-shadow: 0 18px 42px rgba(0,0,0,0.44);
}
.term-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap;
  padding: 0.55rem 0.9rem; background: var(--elev); border-bottom: 1px solid var(--border);
}
.term-title { display: inline-flex; align-items: center; gap: 0.55rem; font-family: var(--font-mono); font-size: 0.76rem; font-weight: 700; color: var(--ink); letter-spacing: 0.04em; }
.term-dots { display: inline-flex; align-items: center; gap: 5px; }
.term-dot { width: 9px; height: 9px; border-radius: 50%; background: rgba(255,255,255,0.18); }
.term-dot--r { background: #FF5F56; }
.term-dot--y { background: #FFBD2E; }
.term-dot--g { background: #27C93F; }
.term-body { padding: 0.85rem 0.95rem; display: flex; flex-direction: column; gap: 0.65rem; }
.term-screen {
  margin: 0; padding: 0.85rem 1rem; border-radius: 10px; border: 1px solid rgba(255,255,255,0.08);
  background: #050609; color: #E5E7EB; font-family: var(--font-mono); font-size: 0.8rem;
  line-height: 1.55; max-height: 360px; overflow: auto; white-space: pre-wrap; word-break: break-word;
}
.term-prompt-row {
  display: flex; align-items: center; gap: 0.5rem; padding: 0.45rem 0.7rem;
  border-radius: 10px; border: 1px solid rgba(212,173,132,0.34); background: #050609;
}
.term-prompt-sig { color: var(--accent); font-family: var(--font-mono); font-weight: 800; font-size: 0.85rem; }
.term-prompt-row input[type="text"] {
  border: 0; background: transparent; padding: 0.25rem 0.2rem; color: #F8FAFC; font-size: 0.82rem; flex: 1;
}
.term-prompt-row input[type="text"]:focus { outline: none; }
.term-sessions { display: flex; flex-wrap: wrap; gap: 0.45rem; }
.term-sess-pill {
  display: inline-flex; align-items: center; gap: 0.45rem; padding: 0.3rem 0.6rem;
  border-radius: 8px; border: 1px solid var(--border); background: rgba(255,255,255,0.03);
  font-family: var(--font-mono); font-size: 0.74rem; color: var(--prose);
}
.term-sess-pill .btn { padding: 0.22rem 0.56rem; font-size: 0.72rem; }
.term-empty {
  padding: 1.35rem 1rem; border-radius: 10px; border: 1px dashed rgba(255,255,255,0.14);
  background: rgba(255,255,255,0.02); color: #94A3B8; font-family: var(--font-mono); font-size: 0.8rem;
  text-align: center;
}
.pills { display: flex; flex-wrap: wrap; gap: 0.38rem; margin: 0.4rem 0; align-items: center; }
label.field-lbl { display: block; font-size: 0.74rem; font-weight: 700; color: var(--ink); margin: 0.65rem 0 0.25rem; }
input[type="text"], select, textarea {
  width: 100%; border-radius: 9px; border: 1px solid var(--border); background: var(--bg);
  color: var(--ink); padding: 0.52rem 0.7rem; font-family: var(--font-mono); font-size: 0.82rem;
  transition: border-color 140ms ease;
}
input[type="text"]:focus, select:focus, textarea:focus { outline: none; border-color: var(--border-hi); }
textarea { min-height: 112px; resize: vertical; }
.row { display: grid; gap: 0.65rem; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.check-row { display: flex; flex-wrap: wrap; gap: 1rem; margin: 0.7rem 0; font-size: 0.82rem; color: var(--prose); }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 0.36rem;
  padding: 0.44rem 0.92rem; border-radius: 999px; border: 1px solid var(--border);
  background: var(--elev); color: var(--ink); font-weight: 660; font-size: 0.8rem; cursor: pointer;
  text-decoration: none; font-family: var(--font-sans); white-space: nowrap;
  transition: border-color 140ms ease, background-color 140ms ease, transform 120ms ease;
}
.btn:hover { border-color: var(--border-hi); transform: translateY(-1px); }
.btn-primary { background: var(--cta-bg); color: var(--cta-ink); border-color: transparent; }
.btn-danger { border-color: rgba(255,69,58,0.45); background: var(--bad-soft); color: var(--bad); }
.btn-row { display: flex; flex-wrap: wrap; gap: 0.55rem; margin-top: 0.75rem; align-items: center; }
.pair-meta { margin-top: 1rem; }
.pair-meta summary { cursor: pointer; font-size: 0.8rem; font-weight: 660; color: var(--muted); }
.pair-meta .kv { margin-top: 0.65rem; }
.file-list { display: flex; flex-direction: column; gap: 0.14rem; max-height: 520px; overflow-y: auto; margin-top: 0.55rem; }
.file-form { margin: 0; }
.file-row {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  padding: 0.34rem 0.58rem; border-radius: 7px; border: 0; border-left: 2px solid transparent;
  background: transparent; color: var(--prose); font-family: var(--font-mono); font-size: 0.78rem;
  cursor: pointer; text-align: left;
  transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
}
.file-row:hover { background: var(--elev); border-left-color: var(--accent); color: var(--ink); }
.file-row--dir { color: var(--accent-hi); font-weight: 700; }
.file-size { color: var(--muted); font-size: 0.7rem; flex-shrink: 0; }
.code-view {
  background: var(--bg); border: 1px solid var(--border); border-radius: 10px;
  overflow: auto; max-height: 440px; margin-top: 0.55rem; font-family: var(--font-mono); font-size: 0.78rem; line-height: 1.52;
}
.code-table { width: 100%; border-collapse: collapse; }
.code-ln { width: 1%; padding: 0 0.65rem; text-align: right; color: var(--muted); user-select: none; border-right: 1px solid var(--border); vertical-align: top; }
.code-txt { padding: 0 0.85rem; white-space: pre; color: var(--ink); }
.tok-kw { color: var(--syn-kw); font-weight: 600; }
.tok-fn { color: var(--syn-fn); }
.tok-ty { color: var(--syn-ty); }
.tok-str { color: var(--syn-str); }
.tok-num { color: var(--syn-num); }
.tok-cmt { color: var(--syn-cmt); font-style: italic; }
.tok-prop { color: var(--syn-prop); }
.tok-op { color: var(--syn-op); }
.tok-attr { color: var(--syn-attr); }
.tok-tag { color: var(--syn-tag); font-weight: 600; }
.tok-doc { color: var(--syn-doc); font-style: italic; }
:focus-visible { outline: 2px solid var(--border-hi); outline-offset: 2px; }
.approval-capsule-active { border: 1px solid var(--bad); border-radius: 10px; padding: 0.65rem 0.75rem; box-shadow: inset 3px 0 0 var(--bad); background: var(--bad-soft); }
.cvd-pill {
  display: inline-flex; align-items: center; gap: 0.36rem; padding: 0.28rem 0.72rem;
  border-radius: 999px; border: 1px solid var(--border); background: var(--elev);
  color: var(--prose); font-size: 0.76rem; font-weight: 700; cursor: pointer; margin-left: auto;
}
:root:has(#cvd-safe:checked) .cvd-pill { border-color: var(--info); background: var(--info-soft); color: var(--info); }
.search-form { display: flex; gap: 0.4rem; margin: 0.5rem 0 0.65rem; }
.search-form input[type="text"] { padding: 0.38rem 0.6rem; font-size: 0.78rem; }
.search-form .btn { padding: 0.36rem 0.78rem; font-size: 0.78rem; }
.hit-list { display: flex; flex-direction: column; gap: 0.26rem; max-height: 220px; overflow-y: auto; margin-bottom: 0.7rem; padding-bottom: 0.55rem; border-bottom: 1px solid var(--border); }
.hit-row {
  width: 100%; display: flex; flex-direction: column; gap: 0.12rem; padding: 0.36rem 0.55rem;
  border-radius: 8px; border: 1px solid var(--border); background: var(--bg);
  color: var(--ink); font-family: var(--font-mono); font-size: 0.74rem; cursor: pointer; text-align: left;
}
.hit-row:hover { border-color: var(--border-hi); background: var(--elev); }
.hit-loc { color: var(--accent-hi); font-weight: 700; }
.hit-txt { color: var(--prose); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; width: 100%; }
.plan-list { display: grid; gap: 0.34rem; grid-template-columns: 1fr; max-height: 360px; overflow-y: auto; margin-top: 0.65rem; }
@media (min-width: 860px) { .plan-list { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.plan-row {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  padding: 0.48rem 0.72rem; border-radius: 10px; border: 1px solid var(--border);
  background: var(--bg); color: var(--ink); font-size: 0.8rem; cursor: pointer; text-align: left;
}
.plan-row:hover { border-color: var(--border-hi); background: var(--elev); }
.plan-meta { display: flex; flex-direction: column; min-width: 0; gap: 0.1rem; }
.plan-key { font-family: var(--font-mono); font-size: 0.72rem; color: var(--accent-hi); font-weight: 700; }
.plan-title { color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.status-done { border-color: var(--ok); background: var(--ok-soft); color: var(--ok); }
.status-todo { border-color: var(--info); background: var(--info-soft); color: var(--info); }
.status-backlog { border-color: var(--warn); background: var(--warn-soft); color: var(--warn); }
.plan-dag-wrap { margin-top: 0.65rem; padding: 0.7rem; border-radius: 12px; border: 1px solid var(--border); background: var(--bg); overflow-x: auto; }
.plan-dag-svg { display: block; max-width: 100%; height: auto; font-family: var(--font-mono); }
.dag-edge { stroke: var(--muted); stroke-width: 1.5; fill: none; }
.dag-edge--cycle { stroke: var(--bad); stroke-width: 2; stroke-dasharray: 4 3; }
.dag-node rect { fill: var(--panel); stroke: var(--border-hi); stroke-width: 1.2; }
.dag-node--done rect { stroke: var(--ok); fill: var(--ok-soft); }
.dag-node--todo rect { stroke: var(--info); fill: var(--info-soft); }
.dag-node--backlog rect { stroke: var(--warn); fill: var(--warn-soft); }
.dag-node-key { fill: var(--accent-hi); font-size: 11px; font-weight: 700; }
.dag-node-lbl { fill: var(--ink); font-size: 11px; }
.plan-mermaid-box { margin-top: 0.55rem; font-size: 0.76rem; color: var(--prose); }
.plan-mermaid-box summary { cursor: pointer; font-weight: 660; color: var(--accent-hi); }
.plan-mermaid { margin: 0.45rem 0 0; padding: 0.55rem 0.7rem; border-radius: 8px; border: 1px solid var(--border); background: var(--panel); color: var(--ink); font-family: var(--font-mono); font-size: 0.74rem; overflow-x: auto; }
.plan-edit-box { margin-top: 0.65rem; padding: 0.6rem 0.75rem; border-radius: 10px; border: 1px solid var(--border); background: var(--bg); }
.plan-edit-box summary { cursor: pointer; font-size: 0.78rem; font-weight: 660; color: var(--accent-hi); }
.plan-edit-grid { display: grid; gap: 0.65rem; margin-top: 0.65rem; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
.plan-edit-form { display: flex; flex-direction: column; gap: 0.35rem; padding: 0.55rem; border-radius: 8px; border: 1px solid var(--border); background: var(--panel); }
.code-line--hit { background: var(--diff-hunk-bg); }
.code-line--hit .code-ln { color: var(--diff-hunk-fg); font-weight: 700; box-shadow: inset 3px 0 0 var(--accent); }
.diff-add { background: var(--diff-add-bg); color: var(--diff-add-fg); }
.diff-add .code-ln, .diff-add .diff-sig { background: var(--diff-add-bg); color: var(--diff-add-fg); }
.diff-add td:first-child { box-shadow: inset 3px 0 0 var(--diff-add-gutter); }
.diff-del { background: var(--diff-del-bg); color: var(--diff-del-fg); }
.diff-del .code-ln, .diff-del .diff-sig { background: var(--diff-del-bg); color: var(--diff-del-fg); }
.diff-del td:first-child { box-shadow: inset 3px 0 0 var(--diff-del-gutter); }
.diff-ctx { color: var(--prose); }
.diff-sig { width: 1.4rem; padding: 0 0.25rem; text-align: center; user-select: none; color: var(--muted); border-right: 1px solid var(--border); }
.plan-tabs { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 0.55rem 0 0.15rem; }
.plan-tab {
  display: inline-flex; align-items: center; padding: 0.22rem 0.68rem; border-radius: 999px;
  border: 1px solid var(--border); background: var(--elev); color: var(--prose);
  font-size: 0.74rem; font-weight: 660; cursor: pointer;
}
:root:has(#plan-all:checked) .plan-tab[for="plan-all"],
:root:has(#plan-done:checked) .plan-tab[for="plan-done"],
:root:has(#plan-todo:checked) .plan-tab[for="plan-todo"],
:root:has(#plan-backlog:checked) .plan-tab[for="plan-backlog"] {
  background: var(--cta-bg); color: var(--cta-ink); border-color: transparent;
}
:root:has(#plan-done:checked) .plan-item:not(.plan-item--done),
:root:has(#plan-todo:checked) .plan-item:not(.plan-item--todo),
:root:has(#plan-backlog:checked) .plan-item:not(.plan-item--backlog) { display: none; }
.search-wrap { display: flex; flex-direction: column; gap: 0.36rem; margin: 0.5rem 0 0.65rem; }
.search-wrap .search-form { margin: 0; }
.scope-chk { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.74rem; color: var(--muted); cursor: pointer; }
.audit-list { display: flex; flex-direction: column; gap: 0.28rem; max-height: 260px; overflow-y: auto; margin-top: 0.55rem; }
.audit-row {
  display: grid; grid-template-columns: 124px 88px minmax(0, 1fr) auto; gap: 0.55rem; align-items: center;
  padding: 0.36rem 0.6rem; border-radius: 8px; border: 1px solid var(--border); background: var(--bg);
  font-family: var(--font-mono); font-size: 0.74rem; color: var(--prose);
}
.audit-kind { color: var(--ink); font-weight: 700; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.audit-target { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--prose); }
@keyframes tv-oled-drift {
  0% { transform: translate(0, 0); }
  25% { transform: translate(4px, -2px); }
  50% { transform: translate(-4px, 2px); }
  75% { transform: translate(2px, 3px); }
  100% { transform: translate(0, 0); }
}
.tv-shell {
  padding: 5vh 5vw; min-height: 100vh; width: 100%; max-width: 100%; overflow-x: clip;
  display: flex; flex-direction: column; gap: 1.4rem;
  animation: tv-oled-drift 90s ease-in-out infinite;
}
@media (prefers-reduced-motion: reduce) { .tv-shell { animation: none; } }
.btn, .fam-pill, .plan-tab, .mode-opt, .cvd-pill, a.badge { min-height: 24px; min-width: 24px; }
@media (pointer: coarse) {
  .btn, .fam-pill, .plan-tab, .mode-opt, .cvd-pill, a.badge { min-height: 44px; min-width: 44px; }
}
@container (max-width: 520px) {
  .audit-row { grid-template-columns: minmax(0, 1fr); gap: 0.25rem; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; }
  .btn:hover { transform: none; }
}
.diff-section { margin-top: 0.65rem; border: 1px solid var(--border); border-radius: 10px; overflow: hidden; background: var(--panel); }
.diff-section--high { border-color: var(--bad); }
.diff-section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.45rem 0.75rem; background: var(--elev); border-bottom: 1px solid var(--border); font-size: 0.82rem; }
.diff-fold { margin-top: 0.65rem; border: 1px solid var(--border); border-radius: 10px; background: var(--panel); overflow: hidden; }
.diff-fold > summary { cursor: pointer; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.45rem 0.75rem; background: var(--elev); font-size: 0.82rem; color: var(--muted); list-style: none; }
.diff-fold > summary::-webkit-details-marker { display: none; }
.tv-header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; min-width: 0; }
.tv-title { font-size: clamp(2rem, 4.4vw, 3.4rem); letter-spacing: -0.03em; margin: 0; line-height: 1.08; }
.tv-kpis { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
.tv-kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 18px; padding: 1.25rem 1.4rem; min-width: 0; }
.tv-stat { font-size: clamp(2rem, 3.8vw, 3rem); font-weight: 800; font-variant-numeric: tabular-nums; line-height: 1.1; color: var(--ink); }
.tv-label { font-size: 0.86rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; margin-top: 0.35rem; }
.tv-grid { display: grid; gap: 1.1rem; grid-template-columns: repeat(2, minmax(0, 1fr)); }
@media (max-width: 720px) { .tv-grid { grid-template-columns: minmax(0, 1fr); } }
.tv-card { background: var(--panel); border: 1px solid var(--border); border-radius: 18px; padding: 1.25rem 1.4rem; min-width: 0; }
.tv-card.tv-focused { outline: 3px solid var(--accent-hi); outline-offset: 2px; border-color: var(--accent-hi); }
.tv-dpad-nav { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
.tv-card-row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.55rem 0; border-bottom: 1px solid var(--border); font-size: 1.05rem; min-width: 0; }
.tv-card-row > span:first-child { min-width: 0; overflow-wrap: anywhere; }
.tv-card-row:last-child { border-bottom: 0; }
.tv-key { font-family: var(--font-mono); font-size: 0.9rem; color: var(--accent-hi); font-weight: 700; }
.alert {
  padding: 0.82rem 1rem; border-radius: 12px; border: 1px solid var(--border);
  background: var(--info-soft); color: var(--ink); margin-bottom: 1rem; font-size: 0.9rem;
}
.alert-ok { border-color: var(--ok); background: var(--ok-soft); }
.alert-bad { border-color: var(--bad); background: var(--bad-soft); }
.alert-warn { border-color: var(--warn); background: var(--warn-soft); }
.invite-box {
  padding: 0.78rem 0.95rem; border-radius: 12px; border: 1px solid var(--warn);
  background: var(--warn-soft); font-family: var(--font-mono); font-size: 0.82rem;
  margin-top: 0.75rem; word-break: break-all;
}
.kv { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 0.36rem 0.75rem; font-size: 0.83rem; }
.kv dt { color: var(--muted); font-family: var(--font-mono); }
.kv dd { margin: 0; color: var(--ink); font-family: var(--font-mono); word-break: break-all; }
.nav-primary { display: inline-flex; align-items: center; gap: 0.2rem; flex-wrap: wrap; }
.nav-primary a { padding: 0.28rem 0.62rem; border-radius: 8px; text-decoration: none; color: var(--prose); font-size: 0.8rem; font-weight: 560; white-space: nowrap; transition: background-color 140ms ease, color 140ms ease; }
.nav-primary a:hover { background: var(--elev); color: var(--ink); }
.cvd-toggle { display: inline-flex; align-items: center; gap: 0.25rem; height: 30px; padding: 0 0.56rem; border-radius: 999px; border: 1px solid var(--border); background: var(--elev); color: var(--muted); font-size: 0.72rem; font-weight: 650; cursor: pointer; white-space: nowrap; }
:root:has(#cvd-safe:checked) .cvd-toggle { border-color: var(--border-hi); color: var(--ink); }
.site-footer { border-top: 1px solid var(--border); background: var(--panel); margin-top: 2rem; }
.footer-cols { max-width: 1440px; margin: 0 auto; padding: 1.8rem 20px 1.2rem; display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1.4rem; }
.footer-col h4 { margin: 0 0 0.55rem; font-family: var(--font-mono); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--accent-hi); }
.footer-col ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.36rem; }
.footer-col a { color: var(--muted); text-decoration: none; font-size: 0.82rem; }
.footer-col a:hover { color: var(--ink); text-decoration: underline; }
.footer-bottom { border-top: 1px solid var(--border); padding: 0.9rem 20px; }
.footer-inner { max-width: 1440px; margin: 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0.6rem; font-size: 0.78rem; color: var(--muted); }
.footer { border-top: 1px solid var(--border); padding: 1.2rem 20px; text-align: center; font-size: 0.8rem; color: var(--muted); }
"#;

fn hex(c: Rgba8) -> String {
    format!("#{:02X}{:02X}{:02X}", c.r, c.g, c.b)
}

fn rgba(c: Rgba8, alpha: &str) -> String {
    format!("rgba({}, {}, {}, {alpha})", c.r, c.g, c.b)
}

fn emit_family_vars(out: &mut String, selector: &str, id: ThemeId, cvd: bool) {
    let spec = spec_for(id, cvd);
    let chrome = spec.chrome();
    let syn = spec.syntax();
    let diff = spec.diff();
    let is_light = id.polarity() == ThemePolarity::Light;
    let is_hc = matches!(id, ThemeId::HcDark | ThemeId::HcLight);
    let panel = if is_light {
        chrome.bg_recessed
    } else {
        chrome.bg_elevated
    };
    let elev = if is_light {
        chrome.bg_elevated
    } else {
        chrome.bg_overlay
    };
    let border = if is_hc {
        hex(chrome.border_default)
    } else {
        rgba(chrome.border_subtle, "0.30")
    };
    let border_hi = if is_hc {
        if is_light {
            hex(chrome.fg_primary)
        } else {
            hex(chrome.focus_ring)
        }
    } else {
        rgba(chrome.accent_primary, "0.45")
    };
    let shadow_override = if id == ThemeId::ShunyaDark || is_hc {
        " --shadow-card: none;"
    } else {
        ""
    };
    out.push_str(&format!(
        "{selector} {{\n  color-scheme: {};\n  --bg: {}; --panel: {}; --elev: {}; --border: {border}; --border-hi: {border_hi};\n  --ink: {}; --prose: {}; --muted: {};\n  --accent: {}; --accent-hi: {}; --cta-bg: {}; --cta-ink: {};\n  --ok: {}; --ok-soft: {}; --warn: {}; --warn-soft: {};\n  --bad: {}; --bad-soft: {}; --info: {}; --info-soft: {};\n  --syn-kw: {}; --syn-fn: {}; --syn-ty: {}; --syn-str: {}; --syn-num: {}; --syn-cmt: {}; --syn-prop: {}; --syn-op: {}; --syn-attr: {}; --syn-tag: {}; --syn-doc: {};\n  --diff-add-bg: {}; --diff-add-fg: {}; --diff-add-gutter: {};\n  --diff-del-bg: {}; --diff-del-fg: {}; --diff-del-gutter: {};\n  --diff-hunk-bg: {}; --diff-hunk-fg: {};{shadow_override}\n}}\n",
        if is_light { "light" } else { "dark" },
        hex(chrome.bg_canvas),
        hex(panel),
        hex(elev),
        hex(chrome.fg_primary),
        hex(chrome.fg_secondary),
        hex(chrome.fg_muted),
        hex(chrome.accent_primary),
        hex(chrome.accent_primary),
        hex(chrome.fg_primary),
        hex(chrome.fg_inverse),
        hex(chrome.status_pass),
        rgba(chrome.status_pass, "0.12"),
        hex(chrome.status_warn),
        rgba(chrome.status_warn, "0.12"),
        hex(chrome.status_fail),
        rgba(chrome.status_fail, "0.12"),
        hex(chrome.status_info),
        rgba(chrome.status_info, "0.12"),
        hex(syn.keyword),
        hex(syn.function),
        hex(syn.type_name),
        hex(syn.string),
        hex(syn.number),
        hex(syn.comment),
        hex(syn.property),
        hex(syn.operator),
        hex(syn.attribute),
        hex(syn.tag),
        hex(syn.comment_doc),
        hex(diff.add_bg),
        hex(diff.add_fg),
        hex(diff.add_gutter),
        hex(diff.del_bg),
        hex(diff.del_fg),
        hex(diff.del_gutter),
        hex(diff.hunk_bg),
        hex(diff.hunk_fg),
    ));
}

fn emit_syntax_vars(out: &mut String, selector: &str, id: ThemeId, cvd: bool) {
    let spec = spec_for(id, cvd);
    let syn = spec.syntax();
    let diff = spec.diff();
    out.push_str(&format!(
        "{selector} {{\n  --syn-kw: {}; --syn-fn: {}; --syn-ty: {}; --syn-str: {}; --syn-num: {}; --syn-cmt: {}; --syn-prop: {}; --syn-op: {}; --syn-attr: {}; --syn-tag: {}; --syn-doc: {};\n  --diff-add-bg: {}; --diff-add-fg: {}; --diff-add-gutter: {};\n  --diff-del-bg: {}; --diff-del-fg: {}; --diff-del-gutter: {};\n  --diff-hunk-bg: {}; --diff-hunk-fg: {};\n}}\n",
        hex(syn.keyword),
        hex(syn.function),
        hex(syn.type_name),
        hex(syn.string),
        hex(syn.number),
        hex(syn.comment),
        hex(syn.property),
        hex(syn.operator),
        hex(syn.attribute),
        hex(syn.tag),
        hex(syn.comment_doc),
        hex(diff.add_bg),
        hex(diff.add_fg),
        hex(diff.add_gutter),
        hex(diff.del_bg),
        hex(diff.del_fg),
        hex(diff.del_gutter),
        hex(diff.hunk_bg),
        hex(diff.hunk_fg),
    ));
}

/// Builds `/assets/app.css` dynamically from `srx_icons::theme::spec_for` (11 families x 2 polarities x 2 CVD states = 44 live states).
pub fn build_app_css() -> String {
    let mut out = String::from(BASE_APP_CSS);
    out.push_str("/* --- Default Sharbh syntax tokens from srx-icons --- */\n");
    emit_syntax_vars(&mut out, ":root", ThemeId::SharbhDark, false);
    emit_syntax_vars(
        &mut out,
        ":root:has(#mode-day:checked)",
        ThemeId::SharbhLight,
        false,
    );
    out.push_str("@media (prefers-color-scheme: light) {\n");
    emit_syntax_vars(
        &mut out,
        "  :root:has(#mode-auto:checked)",
        ThemeId::SharbhLight,
        false,
    );
    out.push_str("}\n");

    out.push_str("/* --- 10-Family Trinity CSS (44 live states) generated from srx-icons --- */\n");
    let mut auto_light = String::new();
    for &(slug, _, dark_id, light_id) in TRINITY_FAMILIES {
        if slug != "sharbh" {
            let dark_sel = format!(":root:has(#fam-{slug}:checked)");
            emit_family_vars(&mut out, &dark_sel, dark_id, false);
            let day_sel = format!(":root:has(#fam-{slug}:checked):has(#mode-day:checked)");
            emit_family_vars(&mut out, &day_sel, light_id, false);
            let auto_sel = format!("  :root:has(#fam-{slug}:checked):has(#mode-auto:checked)");
            emit_family_vars(&mut auto_light, &auto_sel, light_id, false);
            let dc = spec_for(dark_id, false).chrome();
            out.push_str(&format!(
                ".fam-dot--{slug} {{ background: linear-gradient(135deg, {} 50%, {} 50%); }}\n",
                hex(dc.bg_canvas),
                hex(dc.accent_primary)
            ));
        }
        let cvd_dark_sel = format!(":root:has(#cvd-safe:checked):has(#fam-{slug}:checked)");
        emit_family_vars(&mut out, &cvd_dark_sel, dark_id, true);
        let cvd_day_sel =
            format!(":root:has(#cvd-safe:checked):has(#fam-{slug}:checked):has(#mode-day:checked)");
        emit_family_vars(&mut out, &cvd_day_sel, light_id, true);
        let cvd_auto_sel = format!(
            "  :root:has(#cvd-safe:checked):has(#fam-{slug}:checked):has(#mode-auto:checked)"
        );
        emit_family_vars(&mut auto_light, &cvd_auto_sel, light_id, true);
    }
    if !auto_light.is_empty() {
        out.push_str("@media (prefers-color-scheme: light) {\n");
        out.push_str(&auto_light);
        out.push_str("}\n");
    }
    for &(slug, _, _, _) in TRINITY_FAMILIES {
        out.push_str(&format!(
            ":root:has(#fam-{slug}:checked) .fam-pill[for=\"fam-{slug}\"] {{ border-color: var(--border-hi); background: var(--elev); color: var(--ink); }}\n"
        ));
    }
    out.push_str(":root:has(#fam-shunya:checked):not(:has(#mode-day:checked)) body { background: var(--bg); }\n");
    out.push_str(
        "/* --- Vector icon sprite utility classes --- */\n\
.srx-icon { display: inline-block; vertical-align: middle; flex-shrink: 0; fill: none; stroke: currentColor; }\n\
.srx-icon-16 { width: 16px; height: 16px; }\n\
.srx-icon-20 { width: 20px; height: 20px; }\n\
.srx-icon-24 { width: 24px; height: 24px; }\n\
.srx-icon-48 { width: 48px; height: 48px; }\n\
.srx-icon-sprite { display: none; }\n\
.srx-icon-accent { color: var(--accent-hi); }\n\
.srx-icon-muted { color: var(--muted); }\n\
.srx-icon-ok { color: var(--ok); }\n\
.srx-icon-warn { color: var(--warn); }\n\
.srx-icon-bad { color: var(--bad); }\n\
.file-label { display: inline-flex; align-items: center; gap: 0.42rem; min-width: 0; overflow: hidden; text-overflow: ellipsis; }\n\
.pair-meta summary { display: inline-flex; align-items: center; gap: 0.38rem; }\n\
.srx-ft-kw { color: var(--syn-kw); }\n\
.srx-ft-fn { color: var(--syn-fn); }\n\
.srx-ft-ty { color: var(--syn-ty); }\n\
.srx-ft-str { color: var(--syn-str); }\n\
.srx-ft-num { color: var(--syn-num); }\n\
.srx-ft-cmt { color: var(--syn-cmt); }\n\
.srx-ft-prop { color: var(--syn-prop); }\n\
.srx-ft-op { color: var(--syn-op); }\n\
/* --- Pure-CSS 7-View Workspace Switcher, Density & DX Styles --- */\n\
.ws-nav { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; margin: 0.75rem 0 1rem; padding: 0.35rem; border-radius: 12px; border: 1px solid var(--border); background: var(--panel); position: sticky; top: 56px; z-index: 30; }\n\
.ws-tab { display: inline-flex; align-items: center; gap: 0.36rem; padding: 0.34rem 0.74rem; border-radius: 8px; border: 1px solid transparent; background: transparent; color: var(--muted); font-size: 0.78rem; font-weight: 650; cursor: pointer; white-space: nowrap; transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease; }\n\
.ws-tab:hover { background: var(--elev); color: var(--ink); }\n\
.ws-view { display: none; }\n\
:root:has(#view-workbench:checked) .ws-view[data-view=\"workbench\"],\n\
:root:has(#view-threads:checked) .ws-view[data-view=\"threads\"],\n\
:root:has(#view-workflows:checked) .ws-view[data-view=\"workflows\"],\n\
:root:has(#view-diff:checked) .ws-view[data-view=\"diff\"],\n\
:root:has(#view-control:checked) .ws-view[data-view=\"control\"],\n\
:root:has(#view-plugins:checked) .ws-view[data-view=\"plugins\"],\n\
:root:has(#view-settings:checked) .ws-view[data-view=\"settings\"],\n\
:root:has(#view-all:checked) .ws-view { display: block; }\n\
:root:has(#view-workbench:checked) .ws-tab[for=\"view-workbench\"],\n\
:root:has(#view-threads:checked) .ws-tab[for=\"view-threads\"],\n\
:root:has(#view-workflows:checked) .ws-tab[for=\"view-workflows\"],\n\
:root:has(#view-diff:checked) .ws-tab[for=\"view-diff\"],\n\
:root:has(#view-control:checked) .ws-tab[for=\"view-control\"],\n\
:root:has(#view-plugins:checked) .ws-tab[for=\"view-plugins\"],\n\
:root:has(#view-settings:checked) .ws-tab[for=\"view-settings\"],\n\
:root:has(#view-all:checked) .ws-tab[for=\"view-all\"] { background: var(--elev); border-color: var(--border-hi); color: var(--ink); }\n\
:root:has(#t3-pf-all:checked) .ws-tab[for=\"t3-pf-all\"],\n\
:root:has(#t3-pf-claude:checked) .ws-tab[for=\"t3-pf-claude\"],\n\
:root:has(#t3-pf-codex:checked) .ws-tab[for=\"t3-pf-codex\"],\n\
:root:has(#t3-pf-opencode:checked) .ws-tab[for=\"t3-pf-opencode\"],\n\
:root:has(#t3-pf-local:checked) .ws-tab[for=\"t3-pf-local\"] { background: var(--elev); border-color: var(--border-hi); color: var(--ink); }\n\
:root:has(#t3-pf-claude:checked) .t3-thread-item:not([data-provider=\"claude\"]),\n\
:root:has(#t3-pf-codex:checked) .t3-thread-item:not([data-provider=\"codex\"]),\n\
:root:has(#t3-pf-opencode:checked) .t3-thread-item:not([data-provider=\"opencode\"]),\n\
:root:has(#t3-pf-local:checked) .t3-thread-item:not([data-provider=\"local\"]) { display: none; }\n\
.density-switch { display: inline-flex; align-items: center; gap: 2px; padding: 2px; border-radius: 999px; border: 1px solid var(--border); background: var(--elev); }\n\
.density-pill { display: inline-flex; align-items: center; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.72rem; font-weight: 650; color: var(--muted); cursor: pointer; }\n\
:root:has(#density-compact:checked) .density-pill[for=\"density-compact\"],\n\
:root:has(#density-comfortable:checked) .density-pill[for=\"density-comfortable\"],\n\
:root:has(#density-spacious:checked) .density-pill[for=\"density-spacious\"] { background: var(--cta-bg); color: var(--cta-ink); }\n\
:root:has(#density-compact:checked) .card { padding: 0.72rem; }\n\
:root:has(#density-spacious:checked) .card { padding: 1.45rem; }\n\
.dx-kbd { display: inline-block; padding: 0.12rem 0.42rem; border-radius: 6px; border: 1px solid var(--border-hi); background: var(--elev); font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; color: var(--accent-hi); }\n\
.wt-wf-row { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; margin-top: 0.35rem; }\n\
.thread-card { display: flex; flex-direction: column; gap: 0.45rem; padding: 0.75rem; border-radius: 10px; border: 1px solid var(--border); background: var(--elev); margin-bottom: 0.55rem; }\n\
.ws-jump { text-decoration: none; cursor: pointer; }\n\
.ws-jump:hover { border-color: var(--border-hi); color: var(--ink); }\n\
/* --- Zero-JS Adaptive Fidelity FX Popover & F0-F4 Morph Transforms --- */\n\
.morph-trigger { font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; background: var(--elev); color: var(--accent-hi); border: 1px solid var(--border-hi); border-radius: 999px; padding: 0.2rem 0.56rem; cursor: pointer; }\n\
.morph-trigger:hover { background: var(--panel); color: var(--ink); }\n\
.morph-pop { margin: 0; inset: auto 1rem auto auto; top: 56px; width: min(296px, calc(100vw - 2rem)); padding: 0.75rem; border-radius: 12px; border: 1px solid var(--border-hi); background: var(--panel); color: var(--ink); box-shadow: 0 18px 42px rgba(0, 0, 0, 0.42); }\n\
.morph-pop::backdrop { background: transparent; }\n\
.morph-pop-hd { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem; font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em; color: var(--muted); }\n\
.morph-seg { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0.22rem; padding: 0.2rem; border-radius: 8px; border: 1px solid var(--border); background: var(--elev); }\n\
.morph-opt { display: inline-flex; align-items: center; justify-content: center; min-height: 28px; border-radius: 6px; font-family: var(--font-mono); font-size: 0.7rem; font-weight: 700; color: var(--muted); cursor: pointer; }\n\
.morph-opt:hover { color: var(--ink); background: var(--panel); }\n\
.morph-cap { margin: 0.48rem 0 0; font-size: 0.7rem; color: var(--muted); line-height: 1.35; }\n\
:root:has(#morph-auto:checked) .morph-opt[for=\"morph-auto\"],\n\
:root:has(#morph-f0:checked) .morph-opt[for=\"morph-f0\"],\n\
:root:has(#morph-f1:checked) .morph-opt[for=\"morph-f1\"],\n\
:root:has(#morph-f2:checked) .morph-opt[for=\"morph-f2\"],\n\
:root:has(#morph-f3:checked) .morph-opt[for=\"morph-f3\"],\n\
:root:has(#morph-f4:checked) .morph-opt[for=\"morph-f4\"] { background: var(--cta-bg); color: var(--cta-ink); }\n\
:root:has(#morph-f0:checked) body, :root:has(#morph-f0:checked) .card { font-family: var(--font-mono); }\n\
:root:has(#morph-f0:checked) .card, :root:has(#morph-f0:checked) .ws-nav, :root:has(#morph-f0:checked) .thread-card, :root:has(#morph-f0:checked) .morph-pop { border-radius: 0; box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f0:checked) * { transition: none !important; animation: none !important; }\n\
:root:has(#morph-f1:checked) .card, :root:has(#morph-f1:checked) .ws-nav, :root:has(#morph-f1:checked) .thread-card, :root:has(#morph-f1:checked) .morph-pop { border-radius: 2px; box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f1:checked) * { transition: none !important; animation: none !important; }\n\
:root:has(#morph-f2:checked) .card, :root:has(#morph-f2:checked) .ws-nav, :root:has(#morph-f2:checked) .morph-pop { border-radius: 8px; box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f3:checked) .card { border-radius: 10px; box-shadow: 0 8px 20px rgba(0, 0, 0, 0.22); border-color: var(--border-hi); }\n\
:root:has(#morph-f3:checked) .site-header, :root:has(#morph-f3:checked) .ws-nav { backdrop-filter: blur(8px) saturate(1.1); }\n\
:root:has(#morph-f4:checked) body { background-image: radial-gradient(960px 420px at 14% -4%, color-mix(in srgb, var(--accent) 26%, transparent), transparent 64%), radial-gradient(760px 380px at 88% 8%, color-mix(in srgb, var(--accent-hi) 18%, transparent), transparent 62%); background-attachment: fixed; }\n\
:root:has(#morph-f4:checked) .site-header, :root:has(#morph-f4:checked) .ws-nav, :root:has(#morph-f4:checked) .morph-pop { background: color-mix(in srgb, var(--panel) 78%, transparent); backdrop-filter: blur(16px) saturate(1.35); border-color: var(--border-hi); }\n\
:root:has(#morph-f4:checked) .card { border-radius: 14px; border-color: color-mix(in srgb, var(--accent) 34%, var(--border-hi)); box-shadow: 0 16px 38px rgba(0, 0, 0, 0.34), 0 0 0 1px color-mix(in srgb, var(--accent) 18%, transparent); }\n\
:root:has(#morph-f4:checked) .approval-capsule-active, :root:has(#morph-f4:checked) .badge { backdrop-filter: none; }\n\
:root:has(#cvd-safe:checked) .card, :root:has(#cvd-safe:checked) .morph-pop { border-color: var(--border-hi); }\n\
@media (prefers-reduced-motion: reduce) { .ws-tab, .morph-trigger, .morph-opt, .card { transition: none !important; animation: none !important; } }\n",
    );
    out
}

/// Builds the `/assets/icons.svg` sprite sheet covering all `55` Trinity, `158` UI, and `100` File icons.
#[must_use]
pub fn build_icons_sprite_svg() -> String {
    let reg = srx_icons::DefaultIconRegistry::new();
    let specs = srx_icons::IconRegistry::all_specs(&reg);
    let mut owned: Vec<(String, &'static [u8])> = Vec::with_capacity(
        specs.len() + srx_icons::UI_ICON_SPECS.len() + srx_icons::FILE_ICON_SPECS.len(),
    );
    for spec in specs {
        owned.push((format!("srx-i-{}", spec.id), spec.vector));
    }
    for spec in srx_icons::UI_ICON_SPECS {
        owned.push((format!("srx-i-{}", spec.id), spec.vector));
    }
    for spec in srx_icons::FILE_ICON_SPECS {
        owned.push((format!("srx-i-{}", spec.id), spec.vector));
    }
    let pairs: Vec<(&str, &[u8])> = owned.iter().map(|(id, b)| (id.as_str(), *b)).collect();
    srx_icons::render_svg_sprite(
        &pairs,
        srx_icons::OpticalSize::Size24,
        srx_icons::IconStyle::Outline,
    )
}

/// Renders a zero-JS, zero-inline-style `<svg><use .../></svg>` reference into `/assets/icons.svg`.
#[must_use]
pub fn render_icon_use(id: &str, size: srx_icons::OpticalSize, extra_class: &str) -> String {
    let safe_id: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let safe_cls: String = extra_class
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
        .collect();
    let px = size.px();
    let cls = safe_cls.trim();
    if cls.is_empty() {
        format!(
            r#"<svg class="srx-icon srx-icon-{px}" width="{px}" height="{px}" aria-hidden="true"><use href="/assets/icons.svg#srx-i-{safe_id}"/></svg>"#
        )
    } else {
        format!(
            r#"<svg class="srx-icon srx-icon-{px} {cls}" width="{px}" height="{px}" aria-hidden="true"><use href="/assets/icons.svg#srx-i-{safe_id}"/></svg>"#
        )
    }
}

fn file_tint_class(tint: FileTint) -> &'static str {
    match tint {
        FileTint::Keyword | FileTint::KeywordControl | FileTint::MacroCall | FileTint::Tag => {
            "srx-ft-kw"
        }
        FileTint::Function => "srx-ft-fn",
        FileTint::TypeName => "srx-ft-ty",
        FileTint::String => "srx-ft-str",
        FileTint::Number | FileTint::Constant => "srx-ft-num",
        FileTint::Comment => "srx-ft-cmt",
        FileTint::Property | FileTint::Attribute => "srx-ft-prop",
        FileTint::Operator => "srx-ft-op",
    }
}

/// Renders a BiDi-safe, syntax-tinted (`INV-SURF-13`) `<svg><use .../></svg>` file/folder icon.
#[must_use]
pub fn render_file_icon_use(path: &str, is_dir: bool, size: OpticalSize) -> String {
    let resolved = resolve_file_icon(path, is_dir);
    let tint_cls = if resolved.suspicious_name {
        "srx-icon-muted"
    } else {
        file_tint_class(resolved.icon.tint())
    };
    render_icon_use(resolved.icon.id(), size, tint_cls)
}

/// Renders a zero-JS, zero-inline-style bounded inline SVG DAG and sanitized Mermaid source.
fn render_plan_dag_svg(board: &WorkspacePlanBoard) -> String {
    let mut model = board.to_plan_board_model();
    if model.nodes.is_empty() {
        return String::new();
    }
    let layout = model.compute_layout(false, &[]);
    let mermaid = board.render_mermaid_source();

    let node_w: usize = 168;
    let node_h: usize = 46;
    let gap_x: usize = 24;
    let gap_y: usize = 36;
    let pad: usize = 16;

    let mut positions: std::collections::BTreeMap<&str, (usize, usize)> =
        std::collections::BTreeMap::new();
    let mut max_layer: usize = 0;
    let mut max_order: usize = 0;
    for placed in &layout.nodes {
        if placed.layer > max_layer {
            max_layer = placed.layer;
        }
        if placed.order > max_order {
            max_order = placed.order;
        }
        let x = pad + placed.order * (node_w + gap_x);
        let y = pad + placed.layer * (node_h + gap_y);
        positions.insert(placed.id.as_str(), (x, y));
    }

    let svg_w = pad * 2 + (max_order + 1) * node_w + max_order * gap_x;
    let svg_h = pad * 2 + (max_layer + 1) * node_h + max_layer * gap_y;

    let mut out = format!(
        "<div class=\"plan-dag-wrap\"><svg class=\"plan-dag-svg\" width=\"{svg_w}\" height=\"{svg_h}\" viewBox=\"0 0 {svg_w} {svg_h}\" role=\"img\" aria-label=\"Plan dependency graph\">"
    );
    for edge in &model.edges {
        if let (Some(&(fx, fy)), Some(&(tx, ty))) = (
            positions.get(edge.from.as_str()),
            positions.get(edge.to.as_str()),
        ) {
            let x1 = fx + node_w / 2;
            let y1 = fy + node_h;
            let x2 = tx + node_w / 2;
            let y2 = ty;
            let cls = if edge.cycle_conflict {
                "dag-edge dag-edge--cycle"
            } else {
                "dag-edge"
            };
            out.push_str(&format!(
                "<line class=\"{cls}\" x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\"></line>"
            ));
        }
    }
    for node in &model.nodes {
        let Some(&(x, y)) = positions.get(node.id.as_str()) else {
            continue;
        };
        let cls = match node.status.as_str() {
            "done" => "dag-node dag-node--done",
            "backlog" => "dag-node dag-node--backlog",
            _ => "dag-node dag-node--todo",
        };
        let short_lbl: String = node.label.chars().take(20).collect();
        out.push_str(&format!(
            "<g class=\"{cls}\"><rect x=\"{x}\" y=\"{y}\" width=\"{node_w}\" height=\"{node_h}\" rx=\"8\"></rect>\
<text class=\"dag-node-key\" x=\"{}\" y=\"{}\">{}</text>\
<text class=\"dag-node-lbl\" x=\"{}\" y=\"{}\">{}</text></g>",
            x + 10,
            y + 18,
            html_escape(&node.id),
            x + 10,
            y + 34,
            html_escape(&short_lbl),
        ));
    }
    out.push_str("</svg>");
    out.push_str(&format!(
        "<details class=\"plan-mermaid-box\"><summary>Mermaid Source ({} nodes, {} edges{})</summary>\
<pre class=\"plan-mermaid\">{}</pre></details></div>",
        model.nodes.len(),
        model.edges.len(),
        if layout.cycle_edges > 0 {
            format!(", {} cycle(s)", layout.cycle_edges)
        } else {
            String::new()
        },
        html_escape(&mermaid),
    ));
    out
}

/// Escapes HTML special characters.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn family_radios() -> String {
    let mut out = String::new();
    for (idx, &(slug, _, _, _)) in TRINITY_FAMILIES.iter().enumerate() {
        let chk = if idx == 0 { " checked" } else { "" };
        out.push_str(&format!(
            "<input class=\"sr-only\" type=\"radio\" name=\"srx-fam\" id=\"fam-{slug}\"{chk}>"
        ));
    }
    out
}

fn family_bar() -> String {
    let mut out =
        String::from("<div class=\"fam-bar\" role=\"group\" aria-label=\"Theme family\">");
    for &(slug, name, _, _) in TRINITY_FAMILIES {
        out.push_str(&format!(
            "<label class=\"fam-pill\" for=\"fam-{slug}\"><span class=\"fam-dot fam-dot--{slug}\"></span>{name}</label>"
        ));
    }
    out.push_str("<label class=\"cvd-pill\" for=\"cvd-safe\">CVD Safe</label>");
    out.push_str("</div>\n");
    out
}

/// Renders fail-closed air-gap and proximity posture header badges (`ADR-0017`, `ADR-0018`).
///
/// Suppresses `BLE:ACTIVE` whenever effective egress posture is `AirgapLocal`.
pub fn render_posture_badges_html(
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
) -> String {
    let airgap_local =
        egress == EgressTier::AirgapLocal || airgap.egress_tier == EgressTier::AirgapLocal;
    if airgap_local {
        return format!(
            "<span class=\"badge badge-warn\">{}</span>",
            html_escape(srx_kit::AIRGAP_BADGE_LOCAL)
        );
    }
    let primary_label = if airgap.badge_label.is_empty() {
        format!("{egress:?}")
    } else {
        airgap.badge_label.clone()
    };
    let mut out = format!(
        "<span class=\"badge badge-info\">{}</span>",
        html_escape(&primary_label)
    );
    if proximity.radio_active && !proximity.badge_label.is_empty() {
        out.push_str(&format!(
            "<span class=\"badge badge-warn\" title=\"{}\">{}</span>",
            html_escape(&proximity.hostname_exposure_warning),
            html_escape(&proximity.badge_label),
        ));
    }
    out
}

/// Renders a read-only compute-mesh status badge, suppressed under `AirgapLocal`.
pub fn render_mesh_status_badge_html(egress: EgressTier, banner: &MeshBannerState) -> String {
    if egress == EgressTier::AirgapLocal {
        return String::new();
    }
    let Some(label) = banner.badge_label() else {
        return String::new();
    };
    let cls = if banner.is_alert() {
        "badge-warn"
    } else {
        "badge-info"
    };
    format!("<span class=\"badge {cls}\">{}</span>", html_escape(&label))
}

/// Renders a read-only compute-mesh disclosure card (zero `<form>`, zero `<script>`).
pub fn render_mesh_status_card_html(egress: EgressTier, banner: &MeshBannerState) -> String {
    if egress == EgressTier::AirgapLocal || (!banner.enabled && banner.hold_reason.is_none()) {
        return String::new();
    }
    let badge = banner
        .badge_label()
        .unwrap_or_else(|| "MESH:ACTIVE".to_owned());
    let peers_list = if banner.peers.is_empty() {
        "none".to_owned()
    } else {
        banner
            .peers
            .iter()
            .map(|p| html_escape(&p.peer_short_id))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let hold_text = match banner.hold_reason {
        Some(reason) => format!("{reason:?}"),
        None if banner.paused_until_ns.is_some() => "paused".to_owned(),
        None => "nominal".to_owned(),
    };
    format!(
        "<div class=\"card card-spacer\">\
<h2>Compute &amp; Inference Mesh ({badge})</h2>\
<dl class=\"kv\">\
<dt>paired_peers</dt><dd>{peer_count}</dd>\
<dt>peers</dt><dd>{peers_list}</dd>\
<dt>state</dt><dd>{hold_text}</dd>\
<dt>inspect</dt><dd><code>srx mesh status</code></dd>\
</dl>\
</div>\n",
        badge = html_escape(&badge),
        peer_count = banner.peers.len(),
        peers_list = peers_list,
        hold_text = html_escape(&hold_text),
    )
}

/// Renders a read-only proximity disclosure card when proximity radio is active outside `AirgapLocal`.
pub fn render_proximity_disclosure_card_html(
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
) -> String {
    let airgap_local =
        egress == EgressTier::AirgapLocal || airgap.egress_tier == EgressTier::AirgapLocal;
    if airgap_local || !proximity.radio_active {
        return String::new();
    }
    let ttl_text = format!("TTL remaining: {}s", proximity.ttl_remaining_secs);
    let spool_html = proximity
        .dtn_spool_summary()
        .map(|s| format!("<p class=\"muted\"><code>{}</code></p>", html_escape(&s)))
        .unwrap_or_default();
    format!(
        "<div class=\"card card-spacer\">\
<h2>Proximity Mesh Disclosures ({badge})</h2>\
{spool}\
<dl class=\"kv\">\
<dt>hostname_exposure</dt><dd>{hostname}</dd>\
<dt>controller_power</dt><dd>{power}</dd>\
<dt>session_ttl</dt><dd>{ttl}</dd>\
<dt>oversize_fallback</dt><dd><code>{fallback}</code></dd>\
</dl>\
</div>\n",
        badge = html_escape(srx_kit::PROXIMITY_BADGE_ACTIVE),
        spool = spool_html,
        hostname = html_escape(&proximity.hostname_exposure_warning),
        power = html_escape(&proximity.controller_power_disclosure),
        ttl = html_escape(&ttl_text),
        fallback = html_escape(&proximity.oversize_fallback_hint),
    )
}

fn page_shell(title: &str, egress: EgressTier, body: &str) -> String {
    let airgap = AirgapSurfaceView::from_posture(egress, HostRadioAdvisory::Partial);
    let proximity = ProximitySurfaceView::disabled();
    page_shell_with_posture(title, egress, &airgap, &proximity, body)
}

fn page_shell_with_posture(
    title: &str,
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
    body: &str,
) -> String {
    page_shell_with_mesh_posture(
        title,
        egress,
        airgap,
        proximity,
        &MeshBannerState::disabled(),
        body,
    )
}

fn page_shell_with_mesh_posture(
    title: &str,
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
    mesh: &MeshBannerState,
    body: &str,
) -> String {
    let mut posture_badges = render_posture_badges_html(egress, airgap, proximity);
    posture_badges.push_str(&render_mesh_status_badge_html(egress, mesh));
    let fams = family_radios();
    let brand_icon = render_icon_use("sharbh-mark", OpticalSize::Size16, "");
    let market_icon = render_icon_use("layers", OpticalSize::Size16, "");
    let tv_icon = render_icon_use("tv", OpticalSize::Size16, "");
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"dark light\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"#0D1117\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"#FFFFFF\">\n\
<title>{} — Sharbh Web</title>\n\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\n\
</head>\n\
<body>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-auto\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-day\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-night\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-compact\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-comfortable\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-spacious\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-auto\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f0\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f1\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f2\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f3\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f4\">\n\
<input class=\"sr-only\" type=\"checkbox\" id=\"cvd-safe\">\n\
{fams}\n\
<header class=\"site-header\"><div class=\"header-inner\">\n\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">{brand_icon}</span>SHARBH WEB <span class=\"badge badge-ok\">COOP/COEP</span>{}</a>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">\
<a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">Website</a>\
<a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Hub</a>\
<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>\
<a href=\"/marketplace\">{market_icon}Marketplace</a>\
<a href=\"/?mode=tv\">{tv_icon}TV</a>\
</nav>\n\
<div class=\"pills\">\
<button class=\"badge morph-trigger\" type=\"button\" popovertarget=\"srx-morph-pop\" aria-label=\"Morph visual fidelity\">FX</button>\\
<div id=\"srx-morph-pop\" class=\"morph-pop\" popover=\"auto\" role=\"group\" aria-label=\"Morph visual fidelity\">\
<div class=\"morph-pop-hd\"><span>Morph Fidelity</span><span>0 B JS</span></div>\
<div class=\"morph-seg\">\
<label class=\"morph-opt\" for=\"morph-auto\">Auto</label>\
<label class=\"morph-opt\" for=\"morph-f0\">F0</label>\
<label class=\"morph-opt\" for=\"morph-f1\">F1</label>\
<label class=\"morph-opt\" for=\"morph-f2\">F2</label>\
<label class=\"morph-opt\" for=\"morph-f3\">F3</label>\
<label class=\"morph-opt\" for=\"morph-f4\">F4</label>\
</div>\
<p class=\"morph-cap\">Zone-0 safety badges stay opaque across all tiers.</p>\
</div>\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"mode-day\">Day</label>\
<label class=\"mode-opt\" for=\"mode-auto\">Auto</label>\
<label class=\"mode-opt\" for=\"mode-night\">Night</label>\
</div>\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette\">CVD</label>\
</div>\n\
</div></header>\n\
<main class=\"wrap\" data-srx-render-fallback=\"canvas2d-dom\">{body}</main>\n\
<footer class=\"site-footer\"><div class=\"footer-cols\">\
<div class=\"footer-col\"><h4>Sharbh</h4><ul><li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">sharbh.dev</a></li><li><a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">hub.sharbh.dev</a></li><li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">market.sharbh.dev</a></li><li><a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">app.sharbh.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Shulni</h4><ul><li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev</a></li><li><a href=\"https://shulni.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.shulni.dev/\" rel=\"noopener noreferrer\">hub.shulni.dev</a></li><li><a href=\"https://market.shulni.dev/\" rel=\"noopener noreferrer\">market.shulni.dev</a></li><li><a href=\"https://app.shulni.dev/\" rel=\"noopener noreferrer\">app.shulni.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Prangri</h4><ul><li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev</a></li><li><a href=\"https://prangri.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.prangri.dev/\" rel=\"noopener noreferrer\">hub.prangri.dev</a></li><li><a href=\"https://market.prangri.dev/\" rel=\"noopener noreferrer\">market.prangri.dev</a></li><li><a href=\"https://app.prangri.dev/\" rel=\"noopener noreferrer\">app.prangri.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Workspace</h4><ul><li><a href=\"/marketplace\">Local Marketplace</a></li><li><a href=\"/?mode=tv\">TV Wallboard</a></li><li><a href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\">GitHub Source</a></li></ul></div>\
</div><div class=\"footer-bottom\"><div class=\"footer-inner\"><span>Origin-isolated workspace (app.sharbh.dev / loopback srx web serve) &middot; Apache-2.0 License</span><span>0 Cookies &middot; 0 Web Storage &middot; 0 B JS</span></div></div></footer>\n\
</body>\n\
</html>\n",
        html_escape(title),
        posture_badges,
    )
}

/// Renders the unauthenticated origin-isolated pairing screen (`GET /`).
pub fn render_pairing_page(
    egress: EgressTier,
    is_loopback: bool,
    host_node_id_hex: &str,
    notice: Option<(&str, &str)>,
    relay_count: usize,
) -> String {
    let notice_html = match notice {
        Some((cls, msg)) => format!(
            "<div class=\"alert {}\"><strong>{}</strong></div>\n",
            html_escape(cls),
            html_escape(msg)
        ),
        None => String::new(),
    };
    let ic_shield_ok = render_icon_use("shield-check", OpticalSize::Size16, "srx-icon-ok");
    let ic_shield_btn = render_icon_use("shield-check", OpticalSize::Size16, "");
    let ic_zap = render_icon_use("zap", OpticalSize::Size20, "srx-icon-accent");
    let ic_term = render_icon_use("terminal", OpticalSize::Size16, "");
    let ic_globe = render_icon_use("globe", OpticalSize::Size20, "srx-icon-accent");
    let ic_key = render_icon_use("key", OpticalSize::Size20, "srx-icon-accent");
    let ic_settings = render_icon_use("settings", OpticalSize::Size16, "srx-icon-muted");
    let loopback_card = if is_loopback {
        format!(
            "<div class=\"card card-hi\">\
<h2>{ic_zap}Instant Loopback Session</h2>\
<p>Mint a single-use Ed25519 ticket (&lt;= 120 s TTL) and launch the isolated workspace and live PTY terminal deck.</p>\
<div class=\"btn-row\"><form method=\"post\" action=\"/pair/local\">\
<button class=\"btn btn-primary\" type=\"submit\">{ic_term}Open Local Workspace</button>\
</form></div>\
<p class=\"badge card-spacer\">Loopback only &middot; Zero cookies &middot; In-memory key</p>\
</div>\n"
        )
    } else {
        format!(
            "<div class=\"card\">\
<h2>{ic_globe}Remote Host Mode</h2>\
<p>One-click loopback pairing is disabled on non-loopback binds. Paste a signed PairingTicket JSON from <code>srx web pair-ticket</code>.</p>\
</div>\n"
        )
    };

    let body = format!(
        "<section class=\"hero-pair\">\
<span class=\"badge badge-ok\">{ic_shield_ok}Zero-JS ADE &middot; Strict CSP</span>\
<h1>Sharbh Web Console</h1>\
<p>Inspect code, review diffs, orchestrate worktrees, and run live shell sessions from an origin-isolated browser workbench.</p>\
<div class=\"pills\">\
<span class=\"badge\">COOP: same-origin</span>\
<span class=\"badge\">COEP: require-corp</span>\
<span class=\"badge\">connect-src 'self'</span>\
<span class=\"badge\">Relays: {relay_count}</span>\
</div>\
</section>\n\
<div class=\"pair-shell\">\
{notice_html}\
<div class=\"grid grid-2\">\n\
{loopback_card}\
<div class=\"card\">\
<h2>{ic_key}Manual PairingTicket</h2>\
<p>Paste a signed ticket JSON if QR camera access is unavailable (<code>SRX-WEB-E05</code>).</p>\
<form method=\"post\" action=\"/pair/claim\">\
<label class=\"field-lbl\" for=\"ticket_json\">PairingTicket JSON</label>\
<textarea id=\"ticket_json\" name=\"ticket_json\" placeholder=\"{{\"ticket_id\":...}}\" required></textarea>\
<label class=\"field-lbl\" for=\"expected_sas\">Optional SAS Code (NNN-NNN)</label>\
<input id=\"expected_sas\" type=\"text\" name=\"expected_sas\" placeholder=\"123-456\">\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">{ic_shield_btn}Verify Ticket &amp; Open</button></div>\
</form>\
</div>\n\
</div>\n\
<details class=\"card pair-meta\">\
<summary>{ic_settings}Host Identity &amp; Theme Settings</summary>\
<dl class=\"kv\"><dt>host_node_id</dt><dd>{}</dd><dt>egress_tier</dt><dd>{:?}</dd><dt>document_csp</dt><dd>connect-src 'self'</dd></dl>\
{fbar}\
</details>\
</div>\n",
        html_escape(host_node_id_hex),
        egress,
        fbar = family_bar(),
    );
    page_shell("Pairing", egress, &body)
}

/// Renders a single-use `/r/<slug>` handoff confirmation page.
pub fn render_slug_page(egress: EgressTier, slug: &str) -> String {
    let ic_link = render_icon_use("link", OpticalSize::Size20, "srx-icon-accent");
    let ic_shield = render_icon_use("shield-check", OpticalSize::Size16, "");
    let body = format!(
        "<section class=\"hero\">\
<span class=\"badge badge-warn\">Single-Use Handoff</span>\
<h1>{ic_link} Claim Pairing Link</h1>\
<p>This opaque link expires within 120 seconds and consumes once upon claim (<code>INV-SURF-07</code>).</p>\
</section>\n\
<div class=\"card card-hi\">\
<dl class=\"kv\"><dt>slug</dt><dd>{}</dd></dl>\
<form method=\"post\" action=\"/r/{}\">\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">{ic_shield}Claim &amp; Open Workspace</button><a class=\"btn\" href=\"/\">Cancel</a></div>\
</form>\
</div>\n",
        html_escape(slug),
        html_escape(slug)
    );
    page_shell("Claim Link", egress, &body)
}

fn select_opt(val: &str, current: &str) -> String {
    let sel = if val == current { " selected" } else { "" };
    format!("<option value=\"{val}\"{sel}>{val}</option>")
}

fn render_diff_table_rows(
    lines: &[&str],
    start_ln: usize,
    remaining: usize,
) -> (String, usize, bool) {
    let mut rows = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for line in lines {
        if count >= remaining {
            truncated = true;
            break;
        }
        let (cls, sig) = if line.starts_with("@@") {
            ("code-line--hit", "@")
        } else if line.starts_with('+') && !line.starts_with("+++") {
            ("diff-add", "+")
        } else if line.starts_with('-') && !line.starts_with("---") {
            ("diff-del", "-")
        } else {
            ("diff-ctx", " ")
        };
        rows.push_str(&format!(
            "<tr class=\"{cls}\"><td class=\"code-ln\">{}</td><td class=\"diff-sig\">{sig}</td><td class=\"code-src\">{}</td></tr>",
            start_ln + count + 1,
            html_escape(line),
        ));
        count += 1;
    }
    (rows, count, truncated)
}

fn render_worktree_diff_html(wd: &WorktreeDiffResp) -> String {
    const MAX_WORKTREE_DIFF_LINES: usize = 2_000;

    struct DiffSection<'a> {
        path: String,
        lines: Vec<&'a str>,
        risk: DiffHunkRisk,
        order: usize,
    }

    let mut sections: Vec<DiffSection<'_>> = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_lines: Vec<&str> = Vec::new();
    for line in wd.diff_utf8.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(prev_path) = cur_path.take() {
                let body = cur_lines.join("\n");
                let risk = classify_hunk_risk(&prev_path, &body);
                let order = sections.len();
                sections.push(DiffSection {
                    path: prev_path,
                    lines: cur_lines,
                    risk,
                    order,
                });
                cur_lines = Vec::new();
            }
            let target = rest
                .split_whitespace()
                .nth(1)
                .map(|p| p.strip_prefix("b/").unwrap_or(p))
                .unwrap_or("patch");
            cur_path = Some(target.to_owned());
            cur_lines.push(line);
        } else if cur_path.is_some() {
            if let Some(next_path) = line.strip_prefix("+++ b/")
                && !next_path.is_empty()
            {
                cur_path = Some(next_path.to_owned());
            }
            cur_lines.push(line);
        }
    }
    if let Some(last_path) = cur_path.take() {
        let body = cur_lines.join("\n");
        let risk = classify_hunk_risk(&last_path, &body);
        let order = sections.len();
        sections.push(DiffSection {
            path: last_path,
            lines: cur_lines,
            risk,
            order,
        });
    }

    if sections.is_empty() {
        let all_lines: Vec<&str> = wd.diff_utf8.lines().collect();
        let (mut rows, _, lines_truncated) =
            render_diff_table_rows(&all_lines, 0, MAX_WORKTREE_DIFF_LINES);
        if rows.is_empty() {
            rows.push_str("<tr class=\"diff-ctx\"><td class=\"code-ln\">0</td><td class=\"diff-sig\"> </td><td class=\"code-src\">Clean worktree (no diff).</td></tr>");
        }
        let trunc_badge = if wd.truncated || lines_truncated {
            " <span class=\"badge badge-warn\">Truncated</span>"
        } else {
            ""
        };
        return format!(
            "<div class=\"card-spacer\"><h4>Worktree Diff: <code>{}</code>{trunc_badge}</h4>\
<div class=\"code-view\"><table>{rows}</table></div></div>",
            html_escape(&wd.worktree_id),
        );
    }

    sections.sort_by_key(|s| {
        let rank = match s.risk {
            DiffHunkRisk::High => 0u8,
            DiffHunkRisk::Normal => 1u8,
            DiffHunkRisk::Boilerplate => 2u8,
        };
        (rank, s.order)
    });

    let mut high_cnt = 0usize;
    let mut norm_cnt = 0usize;
    let mut bp_cnt = 0usize;
    for s in &sections {
        match s.risk {
            DiffHunkRisk::High => high_cnt += 1,
            DiffHunkRisk::Normal => norm_cnt += 1,
            DiffHunkRisk::Boilerplate => bp_cnt += 1,
        }
    }
    let mut summary = String::from("<div class=\"pills\">");
    if high_cnt > 0 {
        summary.push_str(&format!(
            "<span class=\"badge badge-bad\">{high_cnt} high-risk</span>"
        ));
    }
    summary.push_str(&format!("<span class=\"badge\">{norm_cnt} normal</span>"));
    if bp_cnt > 0 {
        summary.push_str(&format!(
            "<span class=\"badge\">{bp_cnt} auto-folded</span>"
        ));
    }
    summary.push_str("</div>");

    let mut rendered_lines = 0usize;
    let mut lines_truncated = false;
    let mut body_html = String::new();
    for s in &sections {
        let remaining = MAX_WORKTREE_DIFF_LINES.saturating_sub(rendered_lines);
        if remaining == 0 {
            lines_truncated = true;
            break;
        }
        let (rows, used, hit_cap) = render_diff_table_rows(&s.lines, 0, remaining);
        rendered_lines += used;
        lines_truncated |= hit_cap;
        let path_esc = html_escape(&s.path);
        let line_count = s.lines.len();
        match s.risk {
            DiffHunkRisk::High => body_html.push_str(&format!(
                "<div class=\"diff-section diff-section--high\"><div class=\"diff-section-head\"><span><span class=\"badge badge-bad\">[HIGH]</span> <code>{path_esc}</code></span><span class=\"badge\">{line_count} lines</span></div><div class=\"code-view\"><table>{rows}</table></div></div>"
            )),
            DiffHunkRisk::Normal => body_html.push_str(&format!(
                "<div class=\"diff-section\"><div class=\"diff-section-head\"><code>{path_esc}</code><span class=\"badge\">{line_count} lines</span></div><div class=\"code-view\"><table>{rows}</table></div></div>"
            )),
            DiffHunkRisk::Boilerplate => body_html.push_str(&format!(
                "<details class=\"diff-fold\"><summary><span><span class=\"badge\">[AUTO-FOLD]</span> <code>{path_esc}</code></span><span class=\"badge\">{line_count} lines</span></summary><div class=\"code-view\"><table>{rows}</table></div></details>"
            )),
        }
    }

    let trunc_badge = if wd.truncated || lines_truncated {
        " <span class=\"badge badge-warn\">Truncated</span>"
    } else {
        ""
    };
    format!(
        "<div class=\"card-spacer\"><h4>Worktree Diff: <code>{}</code>{trunc_badge}</h4>{summary}{body_html}</div>",
        html_escape(&wd.worktree_id),
    )
}

/// Renders the authenticated interactive workspace (`explorer`, `code viewer`, sticky `Cedar`, `/r/<slug>` invites).
pub fn render_workspace_page(view: &WorkspaceView<'_>) -> String {
    let tok = html_escape(&view.session.session_token);
    let cur_dir_esc = html_escape(view.current_dir);

    let notice_html = match view.notice {
        Some((cls, msg)) => format!(
            "<div class=\"alert {cls}\"><strong>{}</strong></div>\n",
            html_escape(msg)
        ),
        None => String::new(),
    };

    let decision_html = match view.decision {
        Some((summary, dec)) => {
            let (cls, label) = if dec.cedar_allow && !dec.cedar_forbid {
                ("alert-ok", "PERMIT")
            } else {
                ("alert-bad", "FORBID / APPROVAL REQUIRED")
            };
            let reason = dec.deny_reason.as_deref().unwrap_or("Allowed by policy.");
            let ids = if dec.determining_policy_ids.is_empty() {
                "none".to_owned()
            } else {
                dec.determining_policy_ids.join(", ")
            };
            format!(
                "<div class=\"alert {cls}\">\
<strong>{label}</strong> — {}<br>\
<small>Verdict: <code>{:?}</code> · Reason: {} · Policies: <code>{}</code></small>\
</div>\n",
                html_escape(summary),
                dec.verdict,
                html_escape(reason),
                html_escape(&ids)
            )
        }
        None => String::new(),
    };

    let ic_up = render_icon_use("arrow-up", OpticalSize::Size16, "srx-icon-muted");
    let ic_file_code = render_icon_use("file-code", OpticalSize::Size20, "srx-icon-accent");
    let mut file_rows = String::new();
    if let Some(parent) = parent_rel_dir(view.current_dir) {
        file_rows.push_str(&format!(
            "<form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<button class=\"file-row file-row--dir\" type=\"submit\"><span class=\"file-label\">{ic_up}.. (up)</span><span class=\"file-size\">DIR</span></button>\
</form>",
            html_escape(&parent)
        ));
    }
    for entry in view.entries {
        if entry.is_dir {
            let d_ic = render_file_icon_use(&entry.rel_path, true, OpticalSize::Size16);
            file_rows.push_str(&format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<button class=\"file-row file-row--dir\" type=\"submit\"><span class=\"file-label\">{d_ic}{}/</span><span class=\"file-size\">DIR</span></button>\
</form>",
                html_escape(&entry.rel_path),
                html_escape(&entry.name)
            ));
        } else {
            let f_ic = render_file_icon_use(&entry.rel_path, false, OpticalSize::Size16);
            file_rows.push_str(&format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"file\" value=\"{}\">\
<button class=\"file-row\" type=\"submit\"><span class=\"file-label\">{f_ic}{}</span><span class=\"file-size\">{} B</span></button>\
</form>",
                html_escape(&entry.rel_path),
                html_escape(&entry.name),
                entry.size_bytes
            ));
        }
    }
    if file_rows.is_empty() {
        file_rows.push_str("<p class=\"badge\">No visible entries (or no --workspace set).</p>");
    }

    let code_panel = match view.open_file {
        Some(fv) if fv.is_binary => {
            let open_ic = render_file_icon_use(&fv.rel_path, false, OpticalSize::Size20);
            format!(
                "<h2>{open_ic}{}</h2><p class=\"badge badge-warn\">Binary file ({} B) — preview skipped</p>",
                html_escape(&fv.rel_path),
                fv.size_bytes
            )
        }
        Some(fv) => {
            let open_ic = render_file_icon_use(&fv.rel_path, false, OpticalSize::Size20);
            let mut rows = String::new();
            for (idx, line) in fv.lines.iter().enumerate() {
                let ln = idx + 1;
                let hit_cls = if view.highlight_line == Some(ln) {
                    " class=\"code-line--hit\""
                } else {
                    ""
                };
                rows.push_str(&format!(
                    "<tr id=\"L{ln}\"{hit_cls}><td class=\"code-ln\">{ln}</td><td class=\"code-txt\">{}</td></tr>\n",
                    highlight_line(&fv.rel_path, line)
                ));
            }
            let trunc_badge = if fv.truncated {
                " <span class=\"badge badge-warn\">Truncated at 128 KiB</span>"
            } else {
                ""
            };
            format!(
                "<h2>{open_ic}{} <span class=\"badge badge-ok\">Cedar ReadFile</span>{trunc_badge}</h2>\
<div class=\"code-view\"><table class=\"code-table\"><tbody>{rows}</tbody></table></div>",
                html_escape(&fv.rel_path)
            )
        }
        None => format!(
            "<h2>{ic_file_code}Code Viewer</h2><p>Select any file from <code>{}</code> to inspect line-numbered source under Cedar <code>ReadFile</code> policy gating.</p>",
            html_escape(view.workspace_label)
        ),
    };

    let invite_html = match view.minted_invite {
        Some((slug, exp_ns)) => format!(
            "<div class=\"invite-box\">Single-use invite: <strong>/r/{}</strong> · expires_ns: {exp_ns}</div>",
            html_escape(slug)
        ),
        None => String::new(),
    };

    let p = view.probe_form;
    let action_opts = [
        "ReadFile",
        "WriteFile",
        "ForcePush",
        "EgressHttp",
        "InjectSecret",
    ]
    .iter()
    .map(|v| select_opt(v, &p.action))
    .collect::<String>();
    let auto_opts = ["PairXp", "Manual", "SupervisedWave", "DarkFactory"]
        .iter()
        .map(|v| select_opt(v, &p.autonomy))
        .collect::<String>();
    let sb_opts = ["Tier2OsSandbox", "Tier1MicroVm", "Tier3WorktreeOnly"]
        .iter()
        .map(|v| select_opt(v, &p.sandbox))
        .collect::<String>();
    let tainted_chk = if p.tainted { " checked" } else { "" };
    let approved_chk = if p.human_approved { " checked" } else { "" };

    let dir_label = if view.current_dir.is_empty() {
        "/"
    } else {
        view.current_dir
    };

    let search_q_esc = html_escape(view.search_query);
    let search_hits_html = if !view.search_query.trim().is_empty() {
        let mut out = String::from("<div class=\"hit-list\">");
        out.push_str(&format!(
            "<span class=\"badge badge-info\">{} hit(s) for '{}'</span>",
            view.search_hits.len(),
            search_q_esc
        ));
        for hit in view.search_hits {
            let parent = parent_rel_dir(&hit.rel_path).unwrap_or_default();
            out.push_str(&format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/browse#L{}\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<input type=\"hidden\" name=\"file\" value=\"{}\">\
<input type=\"hidden\" name=\"line\" value=\"{}\">\
<button class=\"hit-row\" type=\"submit\">\
<span class=\"hit-loc\">{}:{}</span>\
<span class=\"hit-txt\">{}</span>\
</button></form>",
                hit.line_number,
                html_escape(&parent),
                html_escape(&hit.rel_path),
                hit.line_number,
                html_escape(&hit.rel_path),
                hit.line_number,
                html_escape(&hit.line_text),
            ));
        }
        out.push_str("</div>");
        out
    } else {
        String::new()
    };

    let plan_html = if !view.plan_board.epics.is_empty() || !view.plan_board.tasks.is_empty() {
        let done_count = view
            .plan_board
            .tasks
            .iter()
            .filter(|t| t.status == "done")
            .count();
        let open_count = view.plan_board.tasks.len().saturating_sub(done_count);
        let mut rows = String::new();
        for item in view
            .plan_board
            .epics
            .iter()
            .chain(view.plan_board.tasks.iter())
        {
            let parent = parent_rel_dir(&item.rel_path).unwrap_or_default();
            let (status_cls, item_cls) = match item.status.as_str() {
                "done" => ("status-done", "plan-item--done"),
                "backlog" => ("status-backlog", "plan-item--backlog"),
                _ => ("status-todo", "plan-item--todo"),
            };
            rows.push_str(&format!(
                "<form class=\"file-form plan-item {item_cls}\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<input type=\"hidden\" name=\"file\" value=\"{}\">\
<button class=\"plan-row\" type=\"submit\">\
<span class=\"plan-meta\"><span class=\"plan-key\">{} · {}</span><span class=\"plan-title\">{}</span></span>\
<span class=\"badge {status_cls}\">{}</span>\
</button></form>",
                html_escape(&parent),
                html_escape(&item.rel_path),
                html_escape(&item.key),
                html_escape(&item.priority),
                html_escape(&item.title),
                html_escape(&item.status),
            ));
        }
        let dag_html = render_plan_dag_svg(view.plan_board);
        let edit_html = if view.session.role == "Operator" {
            let dir_val = html_escape(view.current_dir);
            format!(
                "<details class=\"plan-edit-box\"><summary>Edit Plan Tasks</summary>\
<div class=\"plan-edit-grid\">\
<form class=\"plan-edit-form\" method=\"post\" action=\"/workspace/plan/mutate\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_val}\">\
<input type=\"hidden\" name=\"op\" value=\"create_task\">\
<label class=\"field-lbl\">Create Task</label>\
<input type=\"text\" name=\"key\" placeholder=\"t-new-task\">\
<input type=\"text\" name=\"title\" placeholder=\"Task title\">\
<select name=\"priority\"><option value=\"p0\">p0</option><option value=\"p1\">p1</option><option value=\"p2\" selected>p2</option><option value=\"p3\">p3</option></select>\
<button class=\"btn btn-primary\" type=\"submit\">Create</button></form>\
<form class=\"plan-edit-form\" method=\"post\" action=\"/workspace/plan/mutate\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_val}\">\
<input type=\"hidden\" name=\"op\" value=\"set_status\">\
<label class=\"field-lbl\">Update Status</label>\
<input type=\"text\" name=\"key\" placeholder=\"t-task\">\
<select name=\"status\"><option value=\"backlog\">backlog</option><option value=\"todo\" selected>todo</option><option value=\"in_progress\">in_progress</option><option value=\"in_review\">in_review</option><option value=\"blocked\">blocked</option><option value=\"done\">done</option><option value=\"cancelled\">cancelled</option></select>\
<button class=\"btn\" type=\"submit\">Update</button></form>\
<form class=\"plan-edit-form\" method=\"post\" action=\"/workspace/plan/mutate\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_val}\">\
<label class=\"field-lbl\">Edit Dependency</label>\
<input type=\"text\" name=\"key\" placeholder=\"t-task\">\
<input type=\"text\" name=\"blocker_key\" placeholder=\"t-blocker\">\
<select name=\"op\"><option value=\"add_dep\" selected>add_dep</option><option value=\"remove_dep\">remove_dep</option></select>\
<button class=\"btn\" type=\"submit\">Apply</button></form>\
</div></details>"
            )
        } else {
            String::new()
        };
        let ic_layers = render_icon_use("layers", OpticalSize::Size20, "srx-icon-accent");
        format!(
            "<div class=\"card card-spacer\">\
<input class=\"sr-only\" type=\"radio\" name=\"plan-filter\" id=\"plan-all\" checked>\
<input class=\"sr-only\" type=\"radio\" name=\"plan-filter\" id=\"plan-done\">\
<input class=\"sr-only\" type=\"radio\" name=\"plan-filter\" id=\"plan-todo\">\
<input class=\"sr-only\" type=\"radio\" name=\"plan-filter\" id=\"plan-backlog\">\
<h2>{ic_layers}Live <code>plan/</code> Backlog Board \
<span class=\"badge\">{} epics</span> \
<span class=\"badge\">{} tasks</span> \
<span class=\"badge badge-ok\">{done_count} done</span> \
<span class=\"badge badge-warn\">{open_count} open</span></h2>\
{dag_html}\
{edit_html}\
<div class=\"plan-tabs\" role=\"group\" aria-label=\"Filter plan items\">\
<label class=\"plan-tab\" for=\"plan-all\">All</label>\
<label class=\"plan-tab\" for=\"plan-done\">Done</label>\
<label class=\"plan-tab\" for=\"plan-todo\">Todo</label>\
<label class=\"plan-tab\" for=\"plan-backlog\">Backlog</label>\
</div>\
<div class=\"plan-list\">{rows}</div>\
</div>\n",
            view.plan_board.epics.len(),
            view.plan_board.tasks.len(),
        )
    } else {
        String::new()
    };

    let scope_chk = if view.search_scope_dir {
        " checked"
    } else {
        ""
    };
    let scope_label = if view.current_dir.is_empty() {
        "/"
    } else {
        view.current_dir
    };
    let audit_html = if view.audit_events.is_empty() {
        "<p class=\"badge\">No audit events recorded yet.</p>".to_owned()
    } else {
        let mut rows = String::new();
        for ev in view.audit_events {
            let v_cls = if ev.verdict.contains("DENY") || ev.verdict.contains("FORBID") {
                "badge-bad"
            } else if ev.verdict.contains("OK") || ev.verdict.contains("PERMIT") {
                "badge-ok"
            } else {
                "badge-info"
            };
            rows.push_str(&format!(
                "<div class=\"audit-row\">\
<span class=\"audit-kind\">{}</span>\
<span class=\"badge\">{}</span>\
<span class=\"audit-target\">{}</span>\
<span class=\"badge {v_cls}\">{}</span>\
</div>",
                html_escape(&ev.kind),
                html_escape(&ev.actor_role),
                html_escape(&ev.target),
                html_escape(&ev.verdict),
            ));
        }
        format!("<div class=\"audit-list\">{rows}</div>")
    };

    let diff_default_a = view
        .diff_view
        .map(|d| d.path_a.as_str())
        .or_else(|| view.open_file.map(|f| f.rel_path.as_str()))
        .unwrap_or("Cargo.toml");
    let diff_default_b = view
        .diff_view
        .map(|d| d.path_b.as_str())
        .unwrap_or("README.md");
    let diff_result_html = match view.diff_view {
        Some(dv) => {
            let mut rows = String::new();
            let mut joined = String::new();
            for dl in &dv.lines {
                if !joined.is_empty() {
                    joined.push('\n');
                }
                joined.push_str(&dl.text);
                let (cls, sig) = match dl.kind {
                    DiffLineKind::Added => ("diff-add", "+"),
                    DiffLineKind::Removed => ("diff-del", "-"),
                    DiffLineKind::Context => ("diff-ctx", " "),
                };
                let old_ln = dl.old_line.map(|n| n.to_string()).unwrap_or_default();
                let new_ln = dl.new_line.map(|n| n.to_string()).unwrap_or_default();
                rows.push_str(&format!(
                    "<tr class=\"{cls}\"><td class=\"code-ln\">{old_ln}</td><td class=\"code-ln\">{new_ln}</td><td class=\"diff-sig\">{sig}</td><td class=\"code-txt\">{}</td></tr>\n",
                    html_escape(&dl.text)
                ));
            }
            let risk = classify_hunk_risk(&dv.path_a, &joined)
                .min(classify_hunk_risk(&dv.path_b, &joined));
            let risk_badge = match risk {
                DiffHunkRisk::High => "<span class=\"badge badge-bad\">[HIGH]</span>",
                DiffHunkRisk::Boilerplate => "<span class=\"badge badge-warn\">[AUTO-FOLD]</span>",
                DiffHunkRisk::Normal => "<span class=\"badge\">[STD]</span>",
            };
            let trunc = if dv.truncated {
                " <span class=\"badge badge-warn\">Truncated at 600 lines</span>"
            } else {
                ""
            };
            format!(
                "<div class=\"pills\">{risk_badge}<span class=\"badge badge-ok\">+{}</span><span class=\"badge badge-bad\">-{}</span>{trunc}</div>\
<div class=\"code-view\"><table class=\"code-table\"><tbody>{rows}</tbody></table></div>",
                dv.added, dv.removed
            )
        }
        None => String::new(),
    };
    let ic_diff = render_icon_use("file-diff", OpticalSize::Size20, "srx-icon-accent");
    let diff_card = format!(
        "<div class=\"card card-spacer\">\
<h2>{ic_diff}Pure-Rust File Diff Comparator <span class=\"badge\">44-state DiffTokens</span></h2>\
<p>Compare two confined workspace files via bounded LCS diff under Cedar <code>ReadFile</code> gating.</p>\
<form method=\"post\" action=\"/workspace/diff\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"path_a\">Path A</label><input id=\"path_a\" type=\"text\" name=\"path_a\" value=\"{}\"></div>\
<div><label class=\"field-lbl\" for=\"path_b\">Path B</label><input id=\"path_b\" type=\"text\" name=\"path_b\" value=\"{}\"></div>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Compare Files</button></div>\
</form>\
{diff_result_html}\
</div>\n",
        html_escape(diff_default_a),
        html_escape(diff_default_b),
    );

    let is_operator = view.session.role == "Operator";
    let daemon_badge = if view.daemon.connected {
        "<span class=\"badge badge-ok\">srxd Connected</span>"
    } else {
        "<span class=\"badge badge-warn\">Standalone</span>"
    };
    let mut approval_rows = String::new();
    for ap in &view.daemon.approvals {
        let controls = if is_operator && ap.status == "pending" {
            format!(
                "<div class=\"pills\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/approval\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"approval_id\" value=\"{}\">\
<input type=\"hidden\" name=\"allow\" value=\"1\">\
<button class=\"btn btn-primary\" type=\"submit\">Approve</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/approval\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"approval_id\" value=\"{}\">\
<input type=\"hidden\" name=\"allow\" value=\"0\">\
<button class=\"btn btn-danger\" type=\"submit\">Deny</button></form>\
</div>",
                html_escape(&ap.id),
                html_escape(&ap.id),
            )
        } else {
            format!("<span class=\"badge\">{}</span>", html_escape(&ap.status))
        };
        approval_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{} · {}</span><span class=\"plan-title\">{}</span></span>{controls}</div>",
            html_escape(&ap.id),
            html_escape(&ap.scope),
            html_escape(&ap.title),
        ));
    }
    if approval_rows.is_empty() {
        approval_rows.push_str("<p class=\"badge\">No approvals queued.</p>");
    }
    let mut run_rows = String::new();
    for run in &view.daemon.runs {
        let controls = if is_operator && run.status == "active" {
            format!(
                "<div class=\"pills\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/run\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"run_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"stopped\">\
<button class=\"btn\" type=\"submit\">Stop</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/run\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"run_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"completed\">\
<button class=\"btn btn-primary\" type=\"submit\">Complete</button></form>\
</div>",
                html_escape(&run.id),
                html_escape(&run.id),
            )
        } else {
            format!("<span class=\"badge\">{}</span>", html_escape(&run.status))
        };
        run_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{}</span></span>{controls}</div>",
            html_escape(&run.id),
            html_escape(&run.name),
        ));
    }
    if run_rows.is_empty() {
        run_rows.push_str("<p class=\"badge\">No orchestration runs active.</p>");
    }
    let create_run_form = if is_operator && view.daemon.connected {
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/run/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input class=\"input\" type=\"text\" name=\"name\" placeholder=\"run-name\" required>\
<button class=\"btn btn-primary\" type=\"submit\">Create Run</button></form>"
        )
    } else {
        String::new()
    };
    let create_wt_form = if is_operator && view.daemon.connected {
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/worktree/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input class=\"input\" type=\"text\" name=\"slug\" placeholder=\"wt-slug\" required>\
<button class=\"btn btn-primary\" type=\"submit\">Create Worktree</button></form>"
        )
    } else {
        String::new()
    };
    let mut gate_rows = String::new();
    for gate in &view.daemon.gates {
        let decision_suffix = gate
            .decision
            .as_deref()
            .map(|d| format!(" · {}", html_escape(d)))
            .unwrap_or_default();
        let status_label = match gate.status {
            GateStatus::Open => "open",
            GateStatus::Resolved => "resolved",
        };
        let controls = if is_operator && gate.status == GateStatus::Open {
            let fallback = ["approve".to_owned(), "reject".to_owned()];
            let opts: &[String] = if gate.options.is_empty() {
                &fallback
            } else {
                &gate.options
            };
            let mut btns = String::new();
            for opt in opts.iter().take(3) {
                let opt_esc = html_escape(opt);
                btns.push_str(&format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/gate/resolve\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"gate_id\" value=\"{}\">\
<input type=\"hidden\" name=\"decision\" value=\"{opt_esc}\">\
<button class=\"btn\" type=\"submit\">{opt_esc}</button></form>",
                    html_escape(&gate.id),
                ));
            }
            format!("<div class=\"pills\">{btns}</div>")
        } else {
            format!("<span class=\"badge\">{status_label}{decision_suffix}</span>")
        };
        gate_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{}</span></span>{controls}</div>",
            html_escape(&gate.id),
            html_escape(&gate.question),
        ));
    }
    if gate_rows.is_empty() {
        gate_rows.push_str("<p class=\"badge\">No decision gates.</p>");
    }
    let pair_tv_form = if is_operator && view.daemon.connected {
        format!(
            "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pair/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"surface\" value=\"tv\">\
<input type=\"hidden\" name=\"ttl_secs\" value=\"120\">\
<button class=\"btn\" type=\"submit\">Pair TV (Read-Only)</button></form>"
        )
    } else {
        String::new()
    };
    let mut pair_rows = String::new();
    for pair in &view.daemon.paired_devices {
        let state_label = if pair.revoked {
            "Revoked"
        } else if !pair.approved {
            "Pending Approval"
        } else {
            "Active"
        };
        let approve_btn = if is_operator && !pair.revoked && !pair.approved {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pair/approve\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"device_id\" value=\"{}\">\
<input type=\"hidden\" name=\"approve\" value=\"true\">\
<button class=\"btn btn-primary\" type=\"submit\">Approve</button></form>",
                html_escape(&pair.id),
            )
        } else {
            String::new()
        };
        let revoke_btn = if is_operator && !pair.revoked {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pair/revoke\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"device_id\" value=\"{}\">\
<button class=\"btn\" type=\"submit\">Revoke</button></form>",
                html_escape(&pair.id),
            )
        } else {
            String::new()
        };
        pair_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{state_label}</span></span>{approve_btn}{revoke_btn}</div>",
            html_escape(&pair.surface),
        ));
    }
    if pair_rows.is_empty() {
        pair_rows.push_str("<p class=\"badge\">No paired devices.</p>");
    }
    let mut wt_rows = String::new();
    for wt in &view.daemon.worktrees {
        let diff_btn = if view.daemon.connected {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree-diff\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"worktree_id\" value=\"{}\">\
<button class=\"btn\" type=\"submit\">Diff</button></form>",
                html_escape(&wt.id),
            )
        } else {
            String::new()
        };
        let next_state = match wt.card_state {
            WorktreeCardState::Todo => "in-progress",
            WorktreeCardState::InProgress => "in-review",
            WorktreeCardState::InReview => "completed",
            WorktreeCardState::Completed => "todo",
        };
        let op_wt_btns = if is_operator && view.daemon.connected {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree/card\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"worktree_id\" value=\"{}\">\
<input type=\"hidden\" name=\"card_state\" value=\"{next_state}\">\
<button class=\"btn\" type=\"submit\">Next State</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree/remove\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"worktree_id\" value=\"{}\">\
<input type=\"hidden\" name=\"force\" value=\"true\">\
<button class=\"btn\" type=\"submit\">Remove</button></form>",
                html_escape(&wt.id),
                html_escape(&wt.id),
            )
        } else {
            String::new()
        };
        wt_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{}</span></span><div class=\"pills\"><span class=\"badge\">{}</span>{diff_btn}{op_wt_btns}</div></div>",
            html_escape(&wt.slug),
            html_escape(&wt.branch),
            html_escape(wt.card_state.as_str()),
        ));
    }
    if wt_rows.is_empty() {
        wt_rows.push_str("<p class=\"badge\">No worktrees registered.</p>");
    }
    let worktree_diff_html = match view.worktree_diff {
        Some(wd) => render_worktree_diff_html(wd),
        None => String::new(),
    };
    let mut pty_rows = String::new();
    for sess in &view.daemon.sessions {
        let state_badge = if sess.alive {
            "<span class=\"badge badge-ok\">alive</span>".to_owned()
        } else {
            let code = sess
                .exit_code
                .map(|c| format!("exit {c}"))
                .unwrap_or_else(|| "exited".to_owned());
            format!("<span class=\"badge\">{}</span>", html_escape(&code))
        };
        let kill_btn = if is_operator && sess.alive {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/session/kill\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{}\">\
<button class=\"btn btn-danger\" type=\"submit\">Kill</button></form>",
                html_escape(&sess.session_id),
            )
        } else {
            String::new()
        };
        pty_rows.push_str(&format!(
            "<div class=\"term-sess-pill\">\
<span>{} (pid {})</span>{state_badge}\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/session/read\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{}\">\
<button class=\"btn\" type=\"submit\">Read</button></form>\
{kill_btn}</div>",
            html_escape(&sess.program),
            sess.pid,
            html_escape(&sess.session_id),
        ));
    }
    let spawn_pty_form = if is_operator && view.daemon.connected {
        format!(
            "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/session/spawn\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn btn-primary\" type=\"submit\">+ Spawn Shell</button>\
</form>"
        )
    } else {
        String::new()
    };
    let active_pty_html = match view.active_session_output {
        Some(sr) => {
            let cleaned = sanitize_terminal_output(&sr.data_utf8);
            let display = if cleaned.is_empty() {
                "Shell connected. Run a command below.".to_owned()
            } else {
                html_escape(&cleaned)
            };
            let status_badge = if sr.alive {
                "<span class=\"badge badge-ok\">alive</span>".to_owned()
            } else {
                let code = sr
                    .exit_code
                    .map(|c| format!("exit {c}"))
                    .unwrap_or_else(|| "exited".to_owned());
                format!("<span class=\"badge\">{}</span>", html_escape(&code))
            };
            let write_form = if is_operator && sr.alive {
                format!(
                    "<form method=\"post\" action=\"/workspace/daemon/session/write\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{}\">\
<div class=\"term-prompt-row\">\
<span class=\"term-prompt-sig\">$</span>\
<input type=\"text\" name=\"command\" placeholder=\"Type shell command and press Enter...\">\
<button class=\"btn btn-primary\" type=\"submit\">Run</button>\
</div>\
</form>",
                    html_escape(&sr.session_id),
                )
            } else {
                String::new()
            };
            format!(
                "<div class=\"pills\"><span class=\"badge\">{}</span>{status_badge}<span class=\"badge\">seq {}</span></div>\
<pre class=\"term-screen\">{display}</pre>\
{write_form}",
                html_escape(&sr.session_id),
                sr.next_seq,
            )
        }
        None => {
            let empty_msg = if view.daemon.sessions.is_empty() {
                "No live PTY session yet. Click + Spawn Shell to start an interactive shell."
            } else {
                "Select Read on a shell session above to view live output and send commands."
            };
            format!("<div class=\"term-empty\">{empty_msg}</div>")
        }
    };
    let ic_term_sm = render_icon_use("terminal", OpticalSize::Size16, "srx-icon-accent");
    let terminal_deck_html = format!(
        "<section class=\"term-deck\" aria-label=\"Live PTY Terminal Console\">\
<div class=\"term-bar\">\
<div class=\"term-title\"><span class=\"term-dots\"><span class=\"term-dot term-dot--r\"></span><span class=\"term-dot term-dot--y\"></span><span class=\"term-dot term-dot--g\"></span></span>{ic_term_sm}Live PTY Terminal Console {daemon_badge}</div>\
<div class=\"pills\">{spawn_pty_form}</div>\
</div>\
<div class=\"term-body\">\
<div class=\"term-sessions\">{pty_rows}</div>\
{active_pty_html}\
</div>\
</section>\n"
    );
    let index_row = match &view.daemon.index_status {
        Some(idx) => {
            let badge = if idx.worker_found {
                "badge-ok"
            } else {
                "badge-warn"
            };
            format!(
                "<div class=\"audit-row\"><span class=\"badge {badge}\">Index: {}</span> \
<span class=\"badge\">db={} chunks={} vecs={}</span> \
<code>{}</code></div>",
                if idx.worker_found { "found" } else { "missing" },
                idx.db_present,
                idx.chunks,
                idx.vecs,
                html_escape(&idx.status_line),
            )
        }
        None => "<div class=\"audit-row\"><span class=\"badge\">Index: Unavailable</span></div>"
            .to_owned(),
    };
    let verify_row = match &view.daemon.verify_status {
        Some(vst) => {
            let badge = if vst.worker_found {
                "badge-ok"
            } else {
                "badge-warn"
            };
            let ver = vst
                .worker_version
                .as_deref()
                .map(|v| format!(" <code>{}</code>", html_escape(v)))
                .unwrap_or_default();
            format!(
                "<div class=\"audit-row\"><span class=\"badge {badge}\">Verify: {}</span> \
<span class=\"badge\">cache_db={} advisory_db={}</span>{ver}</div>",
                if vst.worker_found { "found" } else { "missing" },
                vst.cache_db_present,
                vst.advisory_db_present,
            )
        }
        None => "<div class=\"audit-row\"><span class=\"badge\">Verify: Unavailable</span></div>"
            .to_owned(),
    };
    let relay_row = match &view.daemon.relay_status {
        Some(rst) => {
            let badge = if rst.worker_found {
                "badge-ok"
            } else {
                "badge-warn"
            };
            let ver = rst
                .worker_version
                .as_deref()
                .map(|v| format!(" <code>{}</code>", html_escape(v)))
                .unwrap_or_default();
            let tier = html_escape(&format!("{:?}", rst.egress_tier));
            format!(
                "<div class=\"audit-row\"><span class=\"badge {badge}\">Relay: {}</span> \
<span class=\"badge\">tier={tier} allowed={} paired={}</span>{ver}</div>",
                if rst.worker_found { "found" } else { "missing" },
                rst.relay_allowed,
                rst.paired_devices,
            )
        }
        None => "<div class=\"audit-row\"><span class=\"badge\">Relay: Unavailable</span></div>"
            .to_owned(),
    };
    let mcp_row = match &view.daemon.mcp_status {
        Some(mcp) => {
            let badge = if mcp.server_count == 0 || mcp.healthy_count == mcp.server_count {
                "badge-ok"
            } else {
                "badge-warn"
            };
            let mut html = format!(
                "<div class=\"audit-row\"><span class=\"badge {badge}\">MCP: {}/{}</span> \
<span class=\"badge\">proto={} tools={}</span></div>",
                mcp.healthy_count,
                mcp.server_count,
                html_escape(&mcp.protocol_version),
                mcp.total_tools,
            );
            for srv in mcp.servers.iter().take(6) {
                let err_html = srv
                    .last_error
                    .as_deref()
                    .map(|e| format!(" <code>{}</code>", html_escape(e)))
                    .unwrap_or_default();
                let tail_html = srv
                    .stderr_tail
                    .as_deref()
                    .map(|t| format!(" <code>stderr: {}</code>", html_escape(t)))
                    .unwrap_or_default();
                html.push_str(&format!(
                    "<div class=\"audit-row\"><span class=\"badge\">{} [{}]</span> \
<span class=\"badge\">pinned={} tools={}</span>{err_html}{tail_html}</div>",
                    html_escape(&srv.server_id),
                    html_escape(&srv.lifecycle),
                    srv.pinned,
                    srv.tool_count,
                ));
            }
            for tool in mcp.tools.iter().take(6) {
                let srv_esc = html_escape(&tool.server_id);
                let tool_esc = html_escape(&tool.name);
                let desc_esc = html_escape(&tool.description);
                let grant_form = if is_operator && view.daemon.connected {
                    format!(
                        " <form method=\"post\" action=\"/workspace/daemon/mcp/grant\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"web-session\">\
<input type=\"hidden\" name=\"server_id\" value=\"{srv_esc}\">\
<input type=\"hidden\" name=\"tool_name\" value=\"{tool_esc}\">\
<button class=\"btn\" type=\"submit\">Grant</button>\
</form>"
                    )
                } else {
                    String::new()
                };
                html.push_str(&format!(
                    "<div class=\"audit-row\"><span class=\"badge\">tool {srv_esc}/{tool_esc}</span> \
<span>{desc_esc}</span>{grant_form}</div>"
                ));
            }
            if !view.daemon.mcp_grants.is_empty() {
                html.push_str(&format!(
                    "<div class=\"audit-row\"><span class=\"badge\">MCP Grants: {}</span></div>",
                    view.daemon.mcp_grants.len()
                ));
                for grant in view.daemon.mcp_grants.iter().take(6) {
                    let sess_esc = html_escape(&grant.session_id);
                    let srv_esc = html_escape(&grant.server_id);
                    let tool_esc = html_escape(&grant.tool_name);
                    let actions_html = if is_operator && view.daemon.connected {
                        format!(
                            " <div class=\"btn-row\">\
<form method=\"post\" action=\"/workspace/daemon/mcp/call\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{sess_esc}\">\
<input type=\"hidden\" name=\"server_id\" value=\"{srv_esc}\">\
<input type=\"hidden\" name=\"tool_name\" value=\"{tool_esc}\">\
<input type=\"hidden\" name=\"arguments_json\" value=\"{{}}\">\
<button class=\"btn\" type=\"submit\">Call</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/mcp/revoke\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{sess_esc}\">\
<input type=\"hidden\" name=\"server_id\" value=\"{srv_esc}\">\
<input type=\"hidden\" name=\"tool_name\" value=\"{tool_esc}\">\
<button class=\"btn\" type=\"submit\">Revoke</button>\
</form>\
</div>"
                        )
                    } else {
                        String::new()
                    };
                    html.push_str(&format!(
                        "<div class=\"audit-row\"><span class=\"badge\">{sess_esc} {srv_esc}/{tool_esc}</span> \
<span class=\"badge\">risk={:?}</span>{actions_html}</div>",
                        grant.max_risk
                    ));
                }
            }
            html
        }
        None => "<div class=\"audit-row\"><span class=\"badge\">MCP: Unavailable</span></div>"
            .to_owned(),
    };
    let worker_actions_html = if is_operator && view.daemon.connected {
        format!(
            "<div class=\"btn-row\">\
<form method=\"post\" action=\"/workspace/daemon/verify/self-test\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Run Verify Self-Test</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/relay/probe\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Probe Relay</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/mcp/probe\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Probe MCP</button>\
</form>\
</div>"
        )
    } else {
        String::new()
    };
    let ic_cpu = render_icon_use("cpu", OpticalSize::Size16, "srx-icon-accent");
    let ade_model = if view.daemon.usage_model.is_empty() {
        "offline"
    } else {
        view.daemon.usage_model.as_str()
    };
    let ade_breaker = if view.daemon.circuit_breaker_state.is_empty() {
        "unknown"
    } else {
        view.daemon.circuit_breaker_state.as_str()
    };
    let ade_preset = if view.daemon.settings_preset.is_empty() {
        "request_review"
    } else {
        view.daemon.settings_preset.as_str()
    };
    let ade_summary_html = render_antigravity_workbench_html(
        view.daemon,
        &tok,
        &cur_dir_esc,
        is_operator,
        ade_model,
        ade_breaker,
        ade_preset,
    );
    let plugins_panel_html = format!(
        "<div class=\"card-spacer\">{}</div>",
        render_plugin_workspace_panel_html(
            view.daemon.plugins_safe_mode,
            &view.daemon.plugins,
            &view.daemon.plugin_slots,
            &tok,
            &cur_dir_esc,
            is_operator,
        )
    );
    let worker_summary_html = format!(
        "<div class=\"card-spacer\"><h3>{ic_cpu}Workers</h3>{worker_actions_html}\
<div class=\"audit-list\">{index_row}{verify_row}{relay_row}{mcp_row}</div></div>{ade_summary_html}"
    );
    let swarm_rows = if view.daemon.swarm_events.is_empty() {
        "<div class=\"audit-row\"><span class=\"badge\">No recent swarm events.</span></div>"
            .to_owned()
    } else {
        view.daemon
            .swarm_events
            .iter()
            .map(|ev| {
                let badge = match ev.status.as_str() {
                    "passed" | "converged" => "badge-ok",
                    "failed" | "halted" | "rejected" => "badge-warn",
                    _ => "badge-info",
                };
                format!(
                    "<div class=\"audit-row\"><span class=\"badge {badge}\">{}</span> \
<code>{}</code> <span class=\"badge\">{}</span> {}</div>",
                    html_escape(&ev.status),
                    html_escape(&ev.task_key),
                    html_escape(&ev.kind),
                    html_escape(&ev.summary),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let swarm_forms_html = if is_operator && view.daemon.connected {
        format!(
            "<div class=\"btn-row\">\
<form method=\"post\" action=\"/workspace/daemon/swarm/work\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"epic_key\" value=\"e-web\" placeholder=\"epic_key\">\
<input type=\"text\" name=\"task_key\" value=\"t-web\" placeholder=\"task_key\">\
<input type=\"text\" name=\"verify_cmd\" value=\"true\" placeholder=\"verify_cmd\">\
<button class=\"btn\" type=\"submit\">Dispatch Work</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/swarm/loop\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"task_key\" value=\"t-loop\" placeholder=\"task_key\">\
<input type=\"text\" name=\"verify_cmd\" value=\"true\" placeholder=\"verify_cmd\">\
<input type=\"hidden\" name=\"max_generations\" value=\"5\">\
<button class=\"btn\" type=\"submit\">Start Loop</button>\
</form>\
</div>"
        )
    } else {
        String::new()
    };
    let ic_workflow = render_icon_use("workflow", OpticalSize::Size16, "srx-icon-accent");
    let ic_server = render_icon_use("server", OpticalSize::Size20, "srx-icon-accent");
    let ic_shield_alert = render_icon_use("shield-alert", OpticalSize::Size16, "srx-icon-accent");
    let ic_play = render_icon_use("play", OpticalSize::Size16, "srx-icon-accent");
    let ic_shield_check = render_icon_use("shield-check", OpticalSize::Size16, "srx-icon-accent");
    let ic_phone = render_icon_use("smartphone", OpticalSize::Size16, "srx-icon-accent");
    let ic_worktree = render_icon_use("worktree", OpticalSize::Size16, "srx-icon-accent");
    let ic_explorer = render_icon_use("folder-tree", OpticalSize::Size20, "srx-icon-accent");
    let ic_history = render_icon_use("history", OpticalSize::Size20, "srx-icon-accent");
    let ic_lock = render_icon_use("lock", OpticalSize::Size20, "srx-icon-accent");
    let ic_link = render_icon_use("link", OpticalSize::Size20, "srx-icon-accent");
    let swarm_feed_html = format!(
        "<div class=\"card-spacer\"><h3>{ic_workflow}Swarm Feed</h3>{swarm_forms_html}\
<div class=\"audit-list\">{swarm_rows}</div></div>"
    );
    let pending_approvals = view
        .daemon
        .approvals
        .iter()
        .filter(|a| a.status == "pending")
        .count();
    let (approval_beacon_html, approval_panel_cls, approval_hint_html) = if pending_approvals > 0 {
        (
            format!(
                "<a class=\"badge badge-bad\" href=\"#srx-approvals\" data-approval-beacon=\"true\">{ic_shield_alert}Approval Pending ({pending_approvals})</a>"
            ),
            " class=\"approval-capsule-active\"",
            "<p class=\"badge badge-warn\">Choose Allow or Deny for each pending approval.</p>",
        )
    } else {
        (String::new(), "", "")
    };
    let usage_badge_html = match &view.daemon.usage_summary {
        Some(u) => {
            let (label, alert) = format_ambient_usage_badge(
                u.prompt_tokens,
                u.completion_tokens,
                u.total_usd_micros,
                u.task_usd_cap_micros,
                &u.circuit_breaker_state,
            );
            let cls = if alert { "badge badge-warn" } else { "badge" };
            format!("<span class=\"{cls}\">{}</span>", html_escape(&label))
        }
        None => String::new(),
    };
    let ic_pkg_cta = render_icon_use("package", OpticalSize::Size16, "srx-icon-accent");
    let ic_palette = render_icon_use("palette", OpticalSize::Size20, "srx-icon-accent");
    let ic_kbd = render_icon_use("command-palette", OpticalSize::Size20, "srx-icon-accent");
    let ic_tab_wb = render_icon_use("terminal", OpticalSize::Size16, "");
    let ic_tab_th = render_icon_use("message-square", OpticalSize::Size16, "");
    let ic_tab_wf = render_icon_use("workflow", OpticalSize::Size16, "");
    let ic_tab_df = render_icon_use("file-diff", OpticalSize::Size16, "");
    let ic_tab_ct = render_icon_use("shield-check", OpticalSize::Size16, "");
    let ic_tab_pl = render_icon_use("package", OpticalSize::Size16, "");
    let ic_tab_st = render_icon_use("settings", OpticalSize::Size16, "");
    let ic_tab_al = render_icon_use("grid", OpticalSize::Size16, "");
    let safe_mode_badge = if view.daemon.plugins_safe_mode {
        "<span class=\"badge badge-warn\">Plugins SAFE MODE</span>"
    } else {
        ""
    };

    let body = format!(
        "<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-workbench\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-threads\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-workflows\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-diff\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-control\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-plugins\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-settings\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-all\">\n\
<a class=\"skip-link\" href=\"#ws-main\">Skip to workspace</a>\n\
<section class=\"ws-topbar\">\
<div class=\"ws-topbar-left\">\
<h1>Sharbh Web Workspace</h1>\
<div class=\"pills\">\
<span class=\"badge badge-ok\">Session Active ({active_sessions})</span>\
<span class=\"badge badge-info\">SAS: {sas_esc}</span>\
<span class=\"badge\">Role: {role_esc}</span>\
<span class=\"badge\">GPU: {gpu_esc}</span>\
<span class=\"badge\">Workspace: {ws_label_esc}</span>\
{usage_badge_html}\
{safe_mode_badge}\
{approval_beacon_html}\
</div>\
</div>\
<div class=\"ws-topbar-actions\">\
<details class=\"ws-kbd-drawer\"><summary class=\"btn\" aria-label=\"Keyboard shortcuts\">Keys</summary><div class=\"ws-kbd-pop\"><dl class=\"kv\"><dt><kbd class=\"dx-kbd\">Alt+1</kbd></dt><dd>Workbench</dd><dt><kbd class=\"dx-kbd\">Alt+2</kbd></dt><dd>Threads</dd><dt><kbd class=\"dx-kbd\">Alt+3</kbd></dt><dd>Workflows</dd><dt><kbd class=\"dx-kbd\">Alt+4</kbd></dt><dd>Diff &amp; Policy</dd><dt><kbd class=\"dx-kbd\">Alt+5</kbd></dt><dd>Control</dd><dt><kbd class=\"dx-kbd\">Alt+6</kbd></dt><dd>Plugins</dd><dt><kbd class=\"dx-kbd\">Alt+7</kbd></dt><dd>Settings</dd><dt><kbd class=\"dx-kbd\">Alt+0</kbd></dt><dd>All Views</dd></dl></div></details>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Refresh</button></form>\
<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><button class=\"btn btn-danger\" type=\"submit\">Zeroize &amp; Log Out</button></form>\
<form method=\"post\" action=\"/workspace/revoke-all\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><button class=\"btn\" type=\"submit\">Revoke All Sessions</button></form>\
</div>\
</section>\n\
<nav class=\"ws-nav\" aria-label=\"Workspace Views\">\
<label class=\"ws-tab\" for=\"view-workbench\" accesskey=\"1\">{ic_tab_wb}Workbench</label>\
<label class=\"ws-tab\" for=\"view-threads\" accesskey=\"2\">{ic_tab_th}Threads ({t3_count})</label>\
<label class=\"ws-tab\" for=\"view-workflows\" accesskey=\"3\">{ic_tab_wf}Workflows</label>\
<label class=\"ws-tab\" for=\"view-diff\" accesskey=\"4\">{ic_tab_df}Diff &amp; Policy</label>\
<label class=\"ws-tab\" for=\"view-control\" accesskey=\"5\">{ic_tab_ct}Control ({pending_approvals})</label>\
<label class=\"ws-tab\" for=\"view-plugins\" accesskey=\"6\">{ic_tab_pl}Plugins ({plugin_count})</label>\
<label class=\"ws-tab\" for=\"view-settings\" accesskey=\"7\">{ic_tab_st}Settings</label>\
<label class=\"ws-tab\" for=\"view-all\" accesskey=\"0\">{ic_tab_al}All Views</label>\
</nav>\n\
{notice_html}\
{decision_html}\
<div id=\"ws-main\">\n\
<section class=\"ws-view\" data-view=\"workbench\">\n\
<div class=\"ws-grid\">\n\
<div class=\"card\">\
<h2>{ic_explorer}Explorer <span class=\"badge\">{dir_esc}</span></h2>\
<form class=\"search-wrap\" method=\"post\" action=\"/workspace/search\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"search-form\">\
<input type=\"text\" name=\"query\" value=\"{search_q_esc}\" placeholder=\"Search workspace...\">\
<button class=\"btn\" type=\"submit\">Search</button>\
</div>\
<label class=\"scope-chk\"><input type=\"checkbox\" name=\"scope_dir\" value=\"1\"{scope_chk}> Scope to current folder ({scope_esc})</label>\
</form>\
{search_hits_html}\
<div class=\"file-list\">{file_rows}</div>\
</div>\n\
<div class=\"ws-main-col\">\
{terminal_deck_html}\
<div class=\"card card-hi\">{code_panel}</div>\
</div>\n\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"threads\">\n\
<div class=\"card\">\
<h2>{ic_tab_th}Multi-Agent Thread Hub (T3 Code Parity) <span class=\"badge\">Threads: {t3_count}</span> <span class=\"badge\">Pending device approvals: {t3_pending}</span></h2>\
{t3_hub_html}\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"workflows\">\n\
{plan_html}\
<div class=\"card card-spacer\">\
<h2>{ic_worktree}Worktrees, Runs &amp; Swarm {daemon_badge}</h2>\
<p>{daemon_status_esc}</p>\
<div class=\"grid grid-2\">\
<div><h3>{ic_play}Runs</h3>{create_run_form}<div class=\"audit-list\">{run_rows}</div></div>\
<div><h3>{ic_worktree}Worktrees</h3>{create_wt_form}<div class=\"audit-list\">{wt_rows}</div></div>\
</div>\
{worktree_diff_html}\
{swarm_feed_html}\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"diff\">\n\
{diff_card}\
<div class=\"card card-hi card-spacer\">\
<h2>{ic_lock}Live Cedar Policy Evaluator</h2>\
<p>Evaluate real <code>srx-policy::CedarPolicyEngine</code> rules; submitted inputs remain sticky.</p>\
<form method=\"post\" action=\"/workspace/policy\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"action\">Action</label><select id=\"action\" name=\"action\">{action_opts}</select></div>\
<div><label class=\"field-lbl\" for=\"resource_id\">Resource Path / Target</label><input id=\"resource_id\" type=\"text\" name=\"resource_id\" value=\"{res_esc}\"></div>\
</div>\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"autonomy\">AutonomyMode</label><select id=\"autonomy\" name=\"autonomy\">{auto_opts}</select></div>\
<div><label class=\"field-lbl\" for=\"sandbox\">SandboxTier</label><select id=\"sandbox\" name=\"sandbox\">{sb_opts}</select></div>\
</div>\
<div class=\"check-row\">\
<label><input type=\"checkbox\" name=\"tainted\" value=\"1\"{tainted_chk}> Tainted untrusted input</label>\
<label><input type=\"checkbox\" name=\"human_approved\" value=\"1\"{approved_chk}> Human approved</label>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Evaluate Cedar Policy</button></div>\
</form>\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"control\">\n\
<div class=\"card\">\
<h2>{ic_server}Live <code>srxd</code> Control Plane {daemon_badge} <span class=\"badge\">SSE: /api/v1/daemon/events/sse</span></h2>\
<div class=\"btn-row\"><form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Refresh Live State</button>\
</form></div>\
<p>{daemon_status_esc}</p>\
<div class=\"grid grid-2\">\n\
<div id=\"srx-approvals\"{approval_panel_cls}><h3>{ic_shield_alert}Approvals</h3>{approval_hint_html}<div class=\"audit-list\">{approval_rows}</div></div>\n\
<div><h3>{ic_shield_check}Decision Gates</h3><div class=\"audit-list\">{gate_rows}</div></div>\n\
</div>\n\
<div class=\"card-spacer\"><h3>{ic_phone}Paired Devices</h3>{pair_tv_form}<div class=\"audit-list\">{pair_rows}</div></div>\n\
{worker_summary_html}\
</div>\n\
<div class=\"card card-spacer\">\
<h2>{ic_history}Live Audit &amp; Telemetry Ledger <span class=\"badge\">{audit_count} event(s)</span></h2>\
<p>Bounded in-memory ring scrubbed with <code>LinearSecretMatcher</code>; zero raw session tokens or secrets stored.</p>\
{audit_html}\
</div>\n\
<div class=\"card card-spacer\">\
<h2>{ic_link}Peer Handoff</h2>\
<form method=\"post\" action=\"/workspace/invite\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\" for=\"invite_role\">Mint Single-Use /r/&lt;slug&gt; Invite (60 s TTL)</label>\
<div class=\"btn-row\">\
<select id=\"invite_role\" name=\"role\"><option value=\"Observer\">Observer</option><option value=\"Operator\">Operator</option></select>\
<button class=\"btn btn-primary\" type=\"submit\">Mint /r/&lt;slug&gt; Invite</button>\
</div>\
</form>\
{invite_html}\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"plugins\">\n\
<div class=\"card\">\
<h2>{ic_pkg_cta}Plugins &amp; Validated UI Slots <span class=\"badge\">Slots: {slot_count}</span> <a class=\"badge ws-jump\" href=\"/marketplace\">Open Marketplace</a></h2>\
{plugins_panel_html}\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"settings\">\n\
<div class=\"grid grid-2\">\n\
<div class=\"card card-hi\">\
<h2>{ic_palette}Appearance, Themes &amp; Density</h2>\
<p>Pure-CSS 44-state Trinity themes with zero JavaScript and zero storage cookies.</p>\
<div class=\"pills card-spacer\">\
<span class=\"badge\">Color Mode</span>\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"mode-day\">Day</label>\
<label class=\"mode-opt\" for=\"mode-auto\">Auto</label>\
<label class=\"mode-opt\" for=\"mode-night\">Night</label>\
</div>\
<span class=\"badge\">Density</span>\
<div class=\"density-switch\" role=\"group\" aria-label=\"UI Density\">\
<label class=\"density-pill\" for=\"density-compact\">Compact</label>\
<label class=\"density-pill\" for=\"density-comfortable\">Comfortable</label>\
<label class=\"density-pill\" for=\"density-spacious\">Spacious</label>\
</div>\
</div>\
{fbar}\
</div>\n\
<div class=\"card\">\
<h2>{ic_kbd}Keyboard &amp; DX Reference</h2>\
<dl class=\"kv\">\
<dt><kbd class=\"dx-kbd\">Alt+1</kbd></dt><dd>Workbench (Explorer + PTY + Code)</dd>\
<dt><kbd class=\"dx-kbd\">Alt+2</kbd></dt><dd>Multi-Agent Thread Hub</dd>\
<dt><kbd class=\"dx-kbd\">Alt+3</kbd></dt><dd>Workflows (Plan DAG + Worktrees + Runs)</dd>\
<dt><kbd class=\"dx-kbd\">Alt+4</kbd></dt><dd>Diff Comparator &amp; Cedar Policy</dd>\
<dt><kbd class=\"dx-kbd\">Alt+5</kbd></dt><dd>Control Plane (Approvals + Gates + Audit)</dd>\
<dt><kbd class=\"dx-kbd\">Alt+6</kbd></dt><dd>Plugins &amp; Validated UI Slots</dd>\
<dt><kbd class=\"dx-kbd\">Alt+7</kbd></dt><dd>Settings, Themes &amp; Security</dd>\
<dt><kbd class=\"dx-kbd\">Alt+0</kbd></dt><dd>Show All Views</dd>\
</dl>\
<p class=\"card-spacer\">CLI: <code>srx doctor</code> &middot; <code>srx thread list</code> &middot; <code>srx plugin install &lt;ref&gt;</code></p>\
</div>\n\
</div>\n\
<div class=\"card card-spacer\">\
<h2>{ic_lock}Session &amp; Security Posture</h2>\
<dl class=\"kv\">\
<dt>sas_code</dt><dd>{sas_esc}</dd>\
<dt>role</dt><dd>{role_esc}</dd>\
<dt>egress_tier</dt><dd>{egress:?}</dd>\
<dt>gpu_backend</dt><dd>{gpu_esc}</dd>\
<dt>storage_secrets</dt><dd>0 (cookies=0, web_storage=0, js=0B)</dd>\
<dt>active_sessions</dt><dd>{active_sessions}</dd>\
</dl>\
</div>\n\
{proximity_disclosure_html}\
{mesh_status_html}\
<div class=\"card-spacer\"><section class=\"card ide-workbench-card\" aria-label=\"Native IDE Workbench\">\
<h3>IDE Workbench &amp; Trust Posture</h3>\
<p class=\"muted\">Breadcrumbs: <code>{ws_label_esc}</code> &rsaquo; <code>{dir_esc}</code></p>\
<p><span class=\"badge badge-warn\">Workspace Trust: Restricted Mode (fail-closed)</span></p>\
<p class=\"muted\">Views: Problems &middot; Output &middot; Debug &middot; Tests &middot; Notebooks &middot; Plugins &middot; Settings &amp; Keybindings</p>\
<p class=\"muted\">Passive VS Code import (zero script execution): <code>srx ide import-vscode</code> &middot; API: <code>GET /api/v1/ide/state</code></p>\
</section></div>\n\
<div class=\"card-spacer\">{oc_hub_html}</div>\n\
</section>\n\
</div>\n",
        active_sessions = view.active_sessions,
        sas_esc = html_escape(&view.session.sas_code),
        role_esc = html_escape(&view.session.role),
        gpu_esc = html_escape(&view.session.gpu_backend),
        ws_label_esc = html_escape(view.workspace_label),
        dir_esc = html_escape(dir_label),
        scope_esc = html_escape(scope_label),
        audit_count = view.audit_events.len(),
        res_esc = html_escape(&p.resource_id),
        egress = view.egress,
        daemon_status_esc = html_escape(&view.daemon.status_message),
        fbar = family_bar(),
        t3_pending = view.daemon.pending_device_approvals,
        t3_count = view.daemon.threads.len(),
        plugin_count = view.daemon.plugins.len(),
        slot_count = view.daemon.plugin_slots.len(),
        t3_hub_html =
            render_thread_hub_html(view.daemon, view.egress, &tok, &cur_dir_esc, is_operator),
        oc_hub_html =
            render_opencode_hub_live(view.daemon, None, "", &tok, &cur_dir_esc, is_operator),
        proximity_disclosure_html = render_proximity_disclosure_card_html(
            view.egress,
            &view.daemon.airgap_view,
            &view.daemon.proximity_view,
        ),
        mesh_status_html = render_mesh_status_card_html(view.egress, &view.daemon.mesh_banner),
    );
    page_shell_with_mesh_posture(
        "Workspace",
        view.egress,
        &view.daemon.airgap_view,
        &view.daemon.proximity_view,
        &view.daemon.mesh_banner,
        &body,
    )
}

/// Renders a strictly read-only 10-foot TV wallboard (`?mode=tv` / `GET /tv`, `VER-SURF-50`).
///
/// Emits zero `<form>` elements, zero session tokens, zero secrets, and zero `PairingTicket` data.
pub fn render_tv_wallboard(view: &TvWallboardView<'_>) -> String {
    let header_view = TvSanitizedView::new(
        format!("Sharbh Wallboard — {}", view.workspace_label),
        "LIVE READ-ONLY",
        TV_OVERSCAN_PERCENT as u8,
        view.disconnected_secs,
        None,
    );
    let badge_cls = if header_view.stale {
        "badge-warn"
    } else {
        "badge-ok"
    };
    let done_count = view
        .plan_board
        .tasks
        .iter()
        .filter(|t| t.status == "done")
        .count();
    let open_count = view.plan_board.tasks.len().saturating_sub(done_count);

    let mut epic_rows = String::new();
    for item in &view.plan_board.epics {
        let san = TvSanitizedView::new(
            &item.title,
            &item.status,
            TV_OVERSCAN_PERCENT as u8,
            0,
            None,
        );
        let st_cls = match san.status_badge.as_str() {
            "done" => "status-done",
            "backlog" => "status-backlog",
            _ => "status-todo",
        };
        epic_rows.push_str(&format!(
            "<div class=\"tv-card-row\"><span><span class=\"tv-key\">{}</span> · {}</span><span class=\"badge {st_cls}\">{}</span></div>",
            html_escape(&item.key),
            html_escape(&san.title),
            html_escape(&san.status_badge),
        ));
    }
    if epic_rows.is_empty() {
        epic_rows.push_str("<div class=\"tv-card-row\">No epics indexed.</div>");
    }

    let mut task_rows = String::new();
    for item in view.plan_board.tasks.iter().take(16) {
        let san = TvSanitizedView::new(
            &item.title,
            &item.status,
            TV_OVERSCAN_PERCENT as u8,
            0,
            None,
        );
        let st_cls = match san.status_badge.as_str() {
            "done" => "status-done",
            "backlog" => "status-backlog",
            _ => "status-todo",
        };
        task_rows.push_str(&format!(
            "<div class=\"tv-card-row\"><span><span class=\"tv-key\">{}</span> · {}</span><span class=\"badge {st_cls}\">{}</span></div>",
            html_escape(&item.key),
            html_escape(&san.title),
            html_escape(&san.status_badge),
        ));
    }
    if task_rows.is_empty() {
        task_rows.push_str("<div class=\"tv-card-row\">No tasks indexed.</div>");
    }

    let active_runs = view
        .daemon
        .runs
        .iter()
        .filter(|r| r.status == "active")
        .count();
    let live_ptys = view.daemon.sessions.iter().filter(|s| s.alive).count();
    let daemon_tv_badge = if view.daemon.connected {
        "<span class=\"badge badge-ok\">srxd LIVE</span>"
    } else {
        "<span class=\"badge badge-warn\">srxd Standalone</span>"
    };
    let mut event_rows = String::new();
    for ev in view.daemon.swarm_events.iter().rev().take(6) {
        let san = TvSanitizedView::new(
            format!("{} {}", ev.task_key, ev.summary),
            &ev.status,
            TV_OVERSCAN_PERCENT as u8,
            0,
            None,
        );
        let st_cls = match san.status_badge.as_str() {
            "passed" | "converged" | "done" => "status-done",
            "failed" | "halted" | "rejected" | "blocked" => "badge-warn",
            _ => "badge-info",
        };
        event_rows.push_str(&format!(
            "<div class=\"tv-card-row\"><span><span class=\"tv-key\">#{} [{}]</span> {}</span><span class=\"badge {st_cls}\">{}</span></div>",
            ev.seq,
            html_escape(&ev.kind),
            html_escape(&san.title),
            html_escape(&san.status_badge),
        ));
    }
    if event_rows.is_empty() {
        event_rows.push_str("<div class=\"tv-card-row\">No live events yet.</div>");
    }
    let meta_refresh = view
        .refresh_secs
        .map(|secs| format!("<meta http-equiv=\"refresh\" content=\"{secs}\">\n"))
        .unwrap_or_default();
    let refresh_btn = if view.refresh_secs.is_some() {
        "<a class=\"btn\" href=\"/tv\">Pause Refresh</a>"
    } else {
        "<a class=\"btn\" href=\"/tv?refresh=10\">Auto-Refresh 10s</a>"
    };
    let refresh_suffix = view
        .refresh_secs
        .map(|secs| format!("&refresh={secs}"))
        .unwrap_or_default();
    let mut profile = TvFocusProfile::new(
        canonical_wallboard_grid(),
        view.focus_tile.max(1),
        1920,
        1080,
    );
    profile.minute_tick = view.oled_minute_tick;
    let active_tile = profile.active_tile;
    let safe_rect = profile.safe_viewport();
    let (oled_dx, oled_dy) = profile.oled_offset();
    let neighbors = profile.neighbors(active_tile);
    let tile_attrs = |id: u64| -> String {
        if id == active_tile {
            format!(
                "class=\"tv-card tv-focused\" data-tv-tile=\"{id}\" tabindex=\"0\" aria-current=\"true\""
            )
        } else {
            format!("class=\"tv-card\" data-tv-tile=\"{id}\" tabindex=\"-1\"")
        }
    };
    let mut dpad_links = String::new();
    for (dir_name, target) in [
        ("up", neighbors.up),
        ("down", neighbors.down),
        ("left", neighbors.left),
        ("right", neighbors.right),
    ] {
        if let Some(next_id) = target {
            dpad_links.push_str(&format!(
                "<a class=\"btn\" data-dpad-{dir_name}=\"{next_id}\" href=\"/tv?focus={next_id}{refresh_suffix}\">{} &rarr; Tile {next_id}</a>",
                html_escape(&dir_name.to_ascii_uppercase()),
            ));
        }
    }
    let daemon_status_text = if view.daemon.connected {
        "Connected"
    } else {
        "Standalone"
    };
    let thread_count = view.daemon.threads.len();
    let mut thread_rows = String::new();
    for t in view.daemon.threads.iter().take(4) {
        let san = TvSanitizedView::new(
            &t.title,
            format!("{}/{}", t.provider, t.model),
            TV_OVERSCAN_PERCENT as u8,
            0,
            None,
        );
        thread_rows.push_str(&format!(
            "<div class=\"tv-card-row\"><span>{}</span><span class=\"badge badge-info\">{}</span></div>",
            html_escape(&san.title),
            html_escape(&san.status_badge),
        ));
    }
    let status_rows = format!(
        "<div class=\"tv-card-row\"><span>Daemon</span><span class=\"badge badge-info\">{daemon_status_text}</span></div>\
<div class=\"tv-card-row\"><span>Thread Hub</span><span class=\"tv-key\">{thread_count}</span></div>\
{thread_rows}\
<div class=\"tv-card-row\"><span>Safe Area (5%)</span><span class=\"tv-key\">{}x{}</span></div>\
<div class=\"tv-card-row\"><span>OLED Shift</span><span class=\"tv-key\">{oled_dx},{oled_dy} px</span></div>\
<div class=\"tv-card-row\"><span>Active Tile</span><span class=\"tv-key\">Tile {active_tile}</span></div>",
        safe_rect.width, safe_rect.height,
    );
    let mut posture_badges = render_posture_badges_html(
        view.egress,
        &view.daemon.airgap_view,
        &view.daemon.proximity_view,
    );
    posture_badges.push_str(&render_mesh_status_badge_html(
        view.egress,
        &view.daemon.mesh_banner,
    ));
    let fams = family_radios();
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
{meta_refresh}<title>{} — Sharbh TV</title>\n\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\n\
</head>\n\
<body>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-auto\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-day\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-night\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-compact\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-comfortable\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-spacious\">\n\
<input class=\"sr-only\" type=\"checkbox\" id=\"cvd-safe\">\n\
{fams}\n\
<main class=\"tv-shell\" data-tv-active-tile=\"{active_tile}\" data-tv-overscan-rect=\"{},{},{},{}\" data-tv-oled-shift=\"{oled_dx},{oled_dy}\">\n\
<header class=\"tv-header\">\n\
<div>\n\
<div class=\"pills\"><span class=\"badge {badge_cls}\">{}</span>{daemon_tv_badge}<span class=\"badge\">Overscan: {}%</span>{posture_badges}</div>\n\
<h1 class=\"tv-title\">{}</h1>\n\
</div>\n\
<div class=\"pills\">{refresh_btn}<a class=\"btn\" href=\"/\">Standard Pairing</a></div>\n\
</header>\n\
<nav class=\"tv-dpad-nav\" aria-label=\"D-pad Focus\">{dpad_links}</nav>\n\
<section class=\"tv-kpis\">\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{}</div><div class=\"tv-label\">Epics</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{}</div><div class=\"tv-label\">Tasks</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{done_count}</div><div class=\"tv-label\">Done</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{open_count}</div><div class=\"tv-label\">Open</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{active_runs}</div><div class=\"tv-label\">Active Runs</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{live_ptys}</div><div class=\"tv-label\">Live PTYs</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{thread_count}</div><div class=\"tv-label\">Threads</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{}</div><div class=\"tv-label\">Active Sessions</div></div>\n\
</section>\n\
<section class=\"tv-grid\">\n\
<div {}><h2>{}Epics</h2>{epic_rows}</div>\n\
<div {}><h2>{}Tasks</h2>{task_rows}</div>\n\
<div {}><h2>{}Live Plan &amp; Swarm Events</h2>{event_rows}</div>\n\
<div {}><h2>{}Workspace &amp; Daemon Status</h2>{status_rows}</div>\n\
</section>\n\
<footer class=\"footer\">Read-Only Kiosk (INV-SURF-10) &middot; OLED Drift Active &middot; 0 Secrets &middot; 0 Cookies &middot; 0 B JS</footer>\n\
</main>\n\
</body>\n\
</html>\n",
        html_escape(&header_view.title),
        safe_rect.x,
        safe_rect.y,
        safe_rect.width,
        safe_rect.height,
        html_escape(&header_view.status_badge),
        header_view.overscan_margin_pct,
        html_escape(&header_view.title),
        view.plan_board.epics.len(),
        view.plan_board.tasks.len(),
        view.active_sessions,
        tile_attrs(1),
        render_icon_use("layers", OpticalSize::Size20, "srx-icon-accent"),
        tile_attrs(2),
        render_icon_use("list", OpticalSize::Size20, "srx-icon-accent"),
        tile_attrs(3),
        render_icon_use("workflow", OpticalSize::Size20, "srx-icon-accent"),
        tile_attrs(4),
        render_icon_use("server", OpticalSize::Size20, "srx-icon-accent"),
    )
}

/// Renders the T3-parity Multi-Agent Thread Hub, pending approvals, Git actions, and settings summary (`FF-189`..`FF-194`).
fn render_thread_hub_html(
    daemon: &DaemonSnapshot,
    egress: EgressTier,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let mut pending_html = String::new();
    for dev in daemon
        .paired_devices
        .iter()
        .filter(|d| !d.revoked && !d.approved)
    {
        let approve_form = if is_operator {
            format!(
                "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pair/approve\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"device_id\" value=\"{}\">\
<button class=\"btn btn-primary\" type=\"submit\">Approve</button></form>",
                html_escape(&dev.id),
            )
        } else {
            "<span class=\"badge\">pending approval</span>".to_owned()
        };
        pending_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">pending</span><span class=\"plan-title\">{} ({})</span></span>{approve_form}</div>",
            html_escape(&dev.surface),
            html_escape(&dev.id),
        ));
    }
    let approvals_block = if pending_html.is_empty() {
        String::new()
    } else {
        format!("<h3>Pending Device Approvals</h3>{pending_html}")
    };

    let default_settings = srx_proto::AntigravitySettingsDto::default();
    let live_settings = daemon
        .antigravity_settings
        .as_ref()
        .unwrap_or(&default_settings);
    let sel = |a: &str, b: &str| if a == b { " selected" } else { "" };
    let render_provider_opts = |selected: &str| {
        let mut out = String::new();
        for p in [
            "claude",
            "codex",
            "cursor",
            "grok",
            "opencode",
            "antigravity",
            "local",
        ] {
            out.push_str(&format!(
                "<option value=\"{p}\"{}>{p}</option>",
                sel(selected, p)
            ));
        }
        out
    };
    let steer_sel = sel(&live_settings.default_prompt_delivery, "steer");
    let queue_sel = sel(&live_settings.default_prompt_delivery, "queue");

    let mut rows = String::new();
    for t in &daemon.threads {
        let tid = html_escape(&t.id);
        let controls = if is_operator {
            let swap_opts = render_provider_opts(&t.provider);
            let revert_form = format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/revert\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<input type=\"text\" name=\"checkpoint_id\" placeholder=\"checkpoint id\" required>\
<input type=\"text\" name=\"expected_tree_oid\" placeholder=\"expected tree (opt)\">\
<button class=\"btn\" type=\"submit\">Revert</button></form>"
            );
            format!(
                "<div class=\"btn-row\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/model\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<select name=\"provider\">{swap_opts}</select>\
<input type=\"text\" name=\"model\" value=\"{}\" placeholder=\"model\">\
<button class=\"btn\" type=\"submit\">Swap</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/queue\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<select name=\"mode\"><option value=\"steer\"{steer_sel}>steer</option><option value=\"queue\"{queue_sel}>queue</option></select>\
<input type=\"text\" name=\"prompt\" placeholder=\"Steer or queue prompt\" required>\
<button class=\"btn\" type=\"submit\">Send</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/handoff\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<select name=\"target_provider\"><option value=\"codex\">codex</option><option value=\"claude\">claude</option><option value=\"opencode\">opencode</option><option value=\"local\">local</option></select>\
<input type=\"hidden\" name=\"target_model\" value=\"default\">\
<button class=\"btn\" type=\"submit\">Handoff</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/checkpoint\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<input type=\"text\" name=\"label\" placeholder=\"checkpoint label\">\
<button class=\"btn\" type=\"submit\">Checkpoint</button></form>\
{revert_form}\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/archive\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<button class=\"btn\" type=\"submit\">Archive</button></form>\
</div>",
                html_escape(&t.model),
            )
        } else {
            String::new()
        };
        let mut cp_html = String::new();
        for cp in daemon
            .thread_checkpoints
            .iter()
            .filter(|c| c.thread_id == t.id)
            .take(4)
        {
            let short_oid: String = cp.tree_oid.chars().take(10).collect();
            let cp_revert = if is_operator {
                format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/revert\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<input type=\"hidden\" name=\"checkpoint_id\" value=\"{}\">\
<input type=\"hidden\" name=\"expected_tree_oid\" value=\"{}\">\
<button class=\"btn\" type=\"submit\">Revert</button></form>",
                    html_escape(&cp.id),
                    html_escape(&cp.tree_oid),
                )
            } else {
                String::new()
            };
            cp_html.push_str(&format!(
                "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">cp t{}</span><span class=\"plan-title\">{} ({}) &middot; {} &middot; {}</span></span>{cp_revert}</div>",
                cp.turn_index,
                html_escape(&cp.label),
                html_escape(&cp.id),
                html_escape(&cp.diff_summary),
                html_escape(&short_oid),
            ));
        }
        let mut q_html = String::new();
        for item in daemon
            .thread_queue
            .iter()
            .filter(|q| q.thread_id == t.id)
            .take(4)
        {
            let prompt_short: String = item.prompt.chars().take(120).collect();
            q_html.push_str(&format!(
                "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"badge\">{}</span><span class=\"plan-title\">{}</span></span></div>",
                html_escape(item.mode.as_str()),
                html_escape(&prompt_short),
            ));
        }
        rows.push_str(&format!(
            "<div class=\"t3-thread-item\" data-provider=\"{}\"><div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}/{}</span><span class=\"plan-title\">{} (env={:?}, turns={}, queued={})</span></span>{controls}</div>{cp_html}{q_html}</div>",
            html_escape(&t.provider),
            html_escape(&t.provider),
            html_escape(&t.model),
            html_escape(&t.title),
            t.env_mode,
            t.turn_count,
            t.queued_count,
        ));
    }
    if rows.is_empty() {
        rows.push_str("<p class=\"badge\">No threads yet. Use srx thread create or POST /api/v1/daemon/threads.</p>");
    }
    let create_form = if is_operator {
        let create_prov_opts = render_provider_opts(&live_settings.default_thread_provider);
        let wt_sel = sel(&live_settings.default_thread_env_mode, "worktree");
        let local_sel = sel(&live_settings.default_thread_env_mode, "local");
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/thread/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"title\" placeholder=\"Thread title\" required>\
<select name=\"provider\">{create_prov_opts}</select>\
<select name=\"env_mode\"><option value=\"worktree\"{wt_sel}>worktree</option><option value=\"local\"{local_sel}>local</option></select>\
<input type=\"text\" name=\"model\" value=\"default\" placeholder=\"model\">\
<button class=\"btn btn-primary\" type=\"submit\">New Thread</button></form>"
        )
    } else {
        String::new()
    };

    let wt_git_block = if is_operator && !daemon.worktrees.is_empty() {
        let mut opts = String::new();
        for wt in &daemon.worktrees {
            opts.push_str(&format!(
                "<option value=\"{}\">{}</option>",
                html_escape(&wt.id),
                html_escape(&wt.slug)
            ));
        }
        let push_action = if egress == EgressTier::AirgapLocal {
            "<span class=\"badge\">Push blocked (AirgapLocal)</span>".to_owned()
        } else {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree/push\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"worktree_id\">{opts}</select>\
<input type=\"text\" name=\"remote\" value=\"origin\" placeholder=\"remote\">\
<button class=\"btn\" type=\"submit\">Push</button></form>"
            )
        };
        let default_base = html_escape(&live_settings.default_pr_base_branch);
        format!(
            "<h3>Worktree Git Actions</h3>\
<div class=\"btn-row\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree/commit\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"worktree_id\">{opts}</select>\
<input type=\"text\" name=\"message\" placeholder=\"Commit message\" required>\
<button class=\"btn\" type=\"submit\">Commit</button></form>\
{push_action}\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worktree/pr-draft\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"worktree_id\">{opts}</select>\
<input type=\"text\" name=\"base_branch\" value=\"{default_base}\" placeholder=\"base\">\
<button class=\"btn\" type=\"submit\">Draft PR</button></form>\
</div>"
        )
    } else {
        String::new()
    };

    let telemetry_block = if live_settings.show_byo_quota_telemetry {
        match daemon.usage_summary.as_ref() {
            Some(u) => {
                let spent = (u.total_usd_micros as f64) / 1_000_000.0;
                let cap = (u.task_usd_cap_micros as f64) / 1_000_000.0;
                format!(
                    "<div class=\"badge-row\">\
<span class=\"badge\">BYO Model: {}</span>\
<span class=\"badge\">Tokens: {} in / {} out</span>\
<span class=\"badge\">Cost: ${spent:.4} / ${cap:.2}</span>\
<span class=\"badge\">Breaker: {}</span>\
</div>",
                    html_escape(&u.active_model),
                    u.prompt_tokens,
                    u.completion_tokens,
                    html_escape(&u.circuit_breaker_state),
                )
            }
            None => String::new(),
        }
    } else {
        String::new()
    };

    let eff_port = live_settings
        .control_plane_port
        .saturating_add(live_settings.control_plane_port_offset);
    let approval_lbl = if live_settings.require_approval_for_new_devices {
        "Required"
    } else {
        "Optional"
    };
    let hooks_lbl = if live_settings.t3_untrusted_hooks_blocked {
        "Blocked"
    } else {
        "Warn"
    };
    let ckpt_lbl = if live_settings.auto_checkpoint_per_turn {
        "On"
    } else {
        "Off"
    };
    let settings_block = format!(
        "<div class=\"badge-row\">\
<span class=\"badge\">Control-Plane: 127.0.0.1:{eff_port}</span>\
<span class=\"badge\">Egress: {egress:?}</span>\
<span class=\"badge\">Device Approval: {approval_lbl}</span>\
<span class=\"badge\">Untrusted t3.json Hooks: {hooks_lbl}</span>\
<span class=\"badge\">Default Provider: {}</span>\
<span class=\"badge\">Default Env: {}</span>\
<span class=\"badge\">Prompt Mode: {}</span>\
<span class=\"badge\">Auto Checkpoint: {ckpt_lbl}</span>\
<span class=\"badge\">PR Base: {}</span>\
</div>",
        html_escape(&live_settings.default_thread_provider),
        html_escape(&live_settings.default_thread_env_mode),
        html_escape(&live_settings.default_prompt_delivery),
        html_escape(&live_settings.default_pr_base_branch),
    );
    let settings_form = if is_operator {
        let sel_bool = |cur: bool, want: bool| if cur == want { " selected" } else { "" };
        let prov_opts = render_provider_opts(&live_settings.default_thread_provider);
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/settings\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"default_thread_provider\">{prov_opts}</select>\
<select name=\"default_thread_env_mode\"><option value=\"worktree\"{}>worktree</option><option value=\"local\"{}>local</option></select>\
<select name=\"default_prompt_delivery\"><option value=\"steer\"{}>steer</option><option value=\"queue\"{}>queue</option></select>\
<input type=\"text\" name=\"default_pr_base_branch\" value=\"{}\" placeholder=\"base branch\">\
<input type=\"number\" name=\"control_plane_port\" min=\"1\" max=\"65535\" value=\"{}\" placeholder=\"port\">\
<input type=\"number\" name=\"control_plane_port_offset\" min=\"0\" max=\"1000\" value=\"{}\" placeholder=\"offset\">\
<select name=\"auto_checkpoint_per_turn\"><option value=\"true\"{}>auto-ckpt: on</option><option value=\"false\"{}>auto-ckpt: off</option></select>\
<select name=\"t3_untrusted_hooks_blocked\"><option value=\"true\"{}>hooks: blocked</option><option value=\"false\"{}>hooks: warn</option></select>\
<select name=\"require_approval_for_new_devices\"><option value=\"true\"{}>device approval: req</option><option value=\"false\"{}>device approval: opt</option></select>\
<select name=\"show_byo_quota_telemetry\"><option value=\"true\"{}>quota: on</option><option value=\"false\"{}>quota: off</option></select>\
<button class=\"btn\" type=\"submit\">Save T3 Settings</button></form>",
            sel(&live_settings.default_thread_env_mode, "worktree"),
            sel(&live_settings.default_thread_env_mode, "local"),
            sel(&live_settings.default_prompt_delivery, "steer"),
            sel(&live_settings.default_prompt_delivery, "queue"),
            html_escape(&live_settings.default_pr_base_branch),
            live_settings.control_plane_port,
            live_settings.control_plane_port_offset,
            sel_bool(live_settings.auto_checkpoint_per_turn, true),
            sel_bool(live_settings.auto_checkpoint_per_turn, false),
            sel_bool(live_settings.t3_untrusted_hooks_blocked, true),
            sel_bool(live_settings.t3_untrusted_hooks_blocked, false),
            sel_bool(live_settings.require_approval_for_new_devices, true),
            sel_bool(live_settings.require_approval_for_new_devices, false),
            sel_bool(live_settings.show_byo_quota_telemetry, true),
            sel_bool(live_settings.show_byo_quota_telemetry, false),
        )
    } else {
        String::new()
    };

    let filter_bar = "<input class=\"sr-only\" type=\"radio\" name=\"t3-pf\" id=\"t3-pf-all\" checked>\
<input class=\"sr-only\" type=\"radio\" name=\"t3-pf\" id=\"t3-pf-claude\">\
<input class=\"sr-only\" type=\"radio\" name=\"t3-pf\" id=\"t3-pf-codex\">\
<input class=\"sr-only\" type=\"radio\" name=\"t3-pf\" id=\"t3-pf-opencode\">\
<input class=\"sr-only\" type=\"radio\" name=\"t3-pf\" id=\"t3-pf-local\">\
<div class=\"btn-row\" role=\"group\" aria-label=\"Filter threads by provider\">\
<label class=\"ws-tab\" for=\"t3-pf-all\">All</label>\
<label class=\"ws-tab\" for=\"t3-pf-claude\">claude</label>\
<label class=\"ws-tab\" for=\"t3-pf-codex\">codex</label>\
<label class=\"ws-tab\" for=\"t3-pf-opencode\">opencode</label>\
<label class=\"ws-tab\" for=\"t3-pf-local\">local</label>\
</div>";
    format!(
        "{approvals_block}{filter_bar}{rows}{create_form}{wt_git_block}{telemetry_block}{settings_block}{settings_form}"
    )
}

/// Canonical 42-provider offline catalog exposed across `srx-web` SSR and JSON APIs.
pub const OPENCODE_WEB_PROVIDERS: &[(&str, &str, &str)] = &[
    ("anthropic", "Cloud Frontier", "tools,vision,reasoning"),
    ("openai", "Cloud Frontier", "tools,vision,reasoning"),
    ("google", "Cloud Frontier", "tools,vision,reasoning"),
    ("google-vertex", "Enterprise Cloud", "tools,vision,iam"),
    ("xai", "Cloud Frontier", "tools,reasoning"),
    ("deepseek", "Cloud Frontier", "tools,reasoning"),
    ("mistral", "Cloud Frontier", "tools,vision"),
    ("qwen", "Cloud Frontier", "tools,reasoning"),
    ("meta-llama", "Cloud Frontier", "tools"),
    ("amazon-bedrock", "Enterprise Cloud", "tools,vision,iam"),
    ("azure-openai", "Enterprise Cloud", "tools,vision,iam"),
    ("azure-ai-foundry", "Enterprise Cloud", "tools,iam"),
    ("cohere", "Cloud Frontier", "tools,rag"),
    ("groq", "Fast Inference", "tools"),
    ("cerebras", "Fast Inference", "tools"),
    ("verda", "Fast Inference", "tools"),
    ("fireworks", "Fast Inference", "tools,vision"),
    ("together", "Fast Inference", "tools,vision"),
    ("openrouter", "Router", "tools,vision,reasoning"),
    ("perplexity", "Search", "web,reasoning"),
    ("nvidia-nim", "Enterprise Cloud", "tools,vision"),
    ("huggingface", "Router", "tools"),
    ("replicate", "Fast Inference", "tools"),
    ("deepinfra", "Fast Inference", "tools"),
    ("sambanova", "Fast Inference", "tools"),
    ("hyperbolic", "Fast Inference", "tools"),
    ("nebius", "Fast Inference", "tools"),
    ("chutes", "Fast Inference", "tools"),
    ("baseten", "Enterprise Cloud", "tools"),
    ("novita", "Fast Inference", "tools"),
    ("moonshot", "Cloud Frontier", "tools,reasoning"),
    ("zhipu", "Cloud Frontier", "tools,vision"),
    ("minimax", "Cloud Frontier", "tools,reasoning"),
    ("yi", "Cloud Frontier", "tools"),
    ("ollama", "Local Airgap", "tools,airgap"),
    ("llama-cpp", "Local Airgap", "tools,airgap"),
    ("mlx-lm", "Local Airgap", "tools,airgap"),
    ("lm-studio", "Local Airgap", "tools,airgap"),
    ("vllm", "Local Airgap", "tools,airgap"),
    ("opencode-zen", "Router", "tools,vision,reasoning"),
    ("opencode-go", "Router", "tools,reasoning"),
    ("gateway", "Router", "tools,policy-gated"),
];

/// Canonical 14 OpenCode settings categories mirrored across Desktop, Web, TUI, and Mobile.
pub const OPENCODE_WEB_SETTINGS_CATEGORIES: &[(&str, &str)] = &[
    (
        "General",
        "Locale, startup mode, and safe workspace defaults.",
    ),
    (
        "Appearance",
        "11 Trinity theme families, CVD-safe mode, and <768 px compact layout.",
    ),
    (
        "Providers",
        "42 offline providers using keychain:// references only.",
    ),
    (
        "Models",
        "Favorites, recents, reasoning effort, and 20% compaction buffer.",
    ),
    (
        "Agents",
        "Build, Plan, General, and Explore modes with custom roles.",
    ),
    (
        "Permissions",
        "Ordered allow/ask/deny rules and Cedar repo -> user -> org hierarchy.",
    ),
    (
        "Timeline",
        "Two-phase shadow-Git revert, thinking blocks, and tool metadata.",
    ),
    (
        "Shortcuts",
        "Mod+Enter send, CUA/Vim/Helix keymaps, and 16 slash commands.",
    ),
    (
        "Servers",
        "Local srxd plus SSH, WSL, and Iroh remote machines.",
    ),
    (
        "Worktrees",
        "Shadow-Git 2 MiB untracked cap and Git 3.0 ChangeId provenance.",
    ),
    (
        "MCP",
        "StreamableHTTP and stdio MCP servers plus WASI 0.3 plugin slots.",
    ),
    (
        "Notifications",
        "Desktop alerts, E2EE push boxes, and local voice safety gate.",
    ),
    (
        "Secrets",
        "OS keyring storage; zero browser storage or plaintext SQLite secrets.",
    ),
    (
        "About",
        "Pure-Rust v0.0.1 pre-GA runtime with automated tests across crates.",
    ),
];

/// Canonical 16 OpenCode slash commands rendered inside the Web DX reference.
pub const OPENCODE_WEB_SLASH_COMMANDS: &[(&str, &str)] = &[
    ("/new", "Create a durable chat session"),
    ("/compact", "Compact older turns with 20% buffer"),
    ("/undo", "Revert the last turn via shadow Git"),
    ("/redo", "Restore the reverted turn"),
    ("/btw", "Ask a read-only side question"),
    ("/models", "Select from 42 offline providers"),
    ("/agent", "Switch Build / Plan / General / Explore"),
    ("/themes", "Switch theme (36 JSON + 10 Sharbh)"),
    ("/sessions", "List, search, or resume sessions"),
    ("/pins", "Toggle or reorder pinned sessions"),
    ("/review", "Open diff review and inline comments"),
    ("/machines", "Switch local, SSH, WSL, or Iroh host"),
    ("/pair", "Generate expiring mobile QR ticket"),
    ("/voice", "Toggle local safety-gated dictation"),
    ("/settings", "Open the 14-category Settings hub"),
    ("/export", "Export secret-sanitized session JSON"),
];

/// Renders the zero-JS SSR Antigravity ADE Workbench covering all 5 parity panels.
pub fn render_antigravity_workbench_html(
    daemon: &crate::daemon::DaemonSnapshot,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
    ade_model: &str,
    ade_breaker: &str,
    ade_preset: &str,
) -> String {
    let subagent_rows = if daemon.subagents.is_empty() {
        "<div class=\"audit-row\"><span class=\"badge\">No active subagents.</span></div>"
            .to_owned()
    } else {
        daemon
            .subagents
            .iter()
            .take(16)
            .map(|sa| {
                let id_esc = html_escape(&sa.conversation_id);
                let controls = if is_operator {
                    format!(
                        "<form method=\"post\" action=\"/workspace/daemon/subagents/message\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"conversation_id\" value=\"{id_esc}\">\
<input type=\"text\" name=\"message\" placeholder=\"Message subagent\" required>\
<button class=\"btn\" type=\"submit\">Send</button></form>\
<form method=\"post\" action=\"/workspace/daemon/subagents/kill\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"conversation_id\" value=\"{id_esc}\">\
<button class=\"btn btn-danger\" type=\"submit\">Kill</button></form>"
                    )
                } else {
                    String::new()
                };
                format!(
                    "<div class=\"audit-row\"><code>{id_esc}</code> \
<span class=\"badge\">{}</span> <span class=\"badge\">{}</span> {} {controls}</div>",
                    html_escape(&sa.type_name),
                    html_escape(&sa.state),
                    html_escape(&sa.role),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let schedule_rows = if daemon.schedules.is_empty() {
        "<div class=\"audit-row\"><span class=\"badge\">No scheduled tasks.</span></div>".to_owned()
    } else {
        daemon
            .schedules
            .iter()
            .take(16)
            .map(|sc| {
                let id_esc = html_escape(&sc.automation_id);
                let next_enabled = if sc.enabled { "0" } else { "1" };
                let toggle_label = if sc.enabled { "Pause" } else { "Resume" };
                let controls = if is_operator {
                    format!(
                        "<form method=\"post\" action=\"/workspace/daemon/schedules/toggle\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"id\" value=\"{id_esc}\">\
<input type=\"hidden\" name=\"enabled\" value=\"{next_enabled}\">\
<button class=\"btn\" type=\"submit\">{toggle_label}</button></form>\
<form method=\"post\" action=\"/workspace/daemon/schedules/run-now\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"id\" value=\"{id_esc}\">\
<button class=\"btn\" type=\"submit\">Run</button></form>\
<form method=\"post\" action=\"/workspace/daemon/schedules/delete\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"id\" value=\"{id_esc}\">\
<button class=\"btn btn-danger\" type=\"submit\">Delete</button></form>"
                    )
                } else {
                    String::new()
                };
                format!(
                    "<div class=\"audit-row\"><code>{}</code> {} \
<span class=\"badge\">enabled={}</span> {controls}</div>",
                    html_escape(&sc.cron_expr),
                    html_escape(&sc.prompt_text),
                    sc.enabled,
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let custom = &daemon.customizations;
    let mut custom_detail = String::new();
    for (cat, items) in [
        ("Rule", custom.rules.as_slice()),
        ("Skill", custom.skills.as_slice()),
        ("Plugin", custom.plugins.as_slice()),
        ("Hook", custom.hooks.as_slice()),
        ("Sidecar", custom.sidecars.as_slice()),
        ("MCP", custom.mcp_servers.as_slice()),
    ] {
        for entry in items.iter().take(16) {
            let trigger_badge = entry
                .trigger
                .as_deref()
                .filter(|t| !t.is_empty())
                .map(|t| format!(" <span class=\"badge\">trigger:{}</span>", html_escape(t)))
                .unwrap_or_default();
            let state_badge = if entry.enabled { "enabled" } else { "disabled" };
            custom_detail.push_str(&format!(
                "<div class=\"audit-row\"><span class=\"badge\">{cat}</span> \
<code>{}</code> <span class=\"badge\">{}</span>{trigger_badge} \
<span class=\"badge\">{state_badge}</span></div>",
                html_escape(&entry.name),
                html_escape(&entry.scope),
            ));
        }
    }
    let custom_summary = format!(
        "<div class=\"audit-row\">\
<span class=\"badge\">Rules: {}</span>\
<span class=\"badge\">Skills: {}</span>\
<span class=\"badge\">Plugins: {}</span>\
<span class=\"badge\">Hooks: {}</span>\
<span class=\"badge\">Sidecars: {}</span>\
<span class=\"badge\">MCP: {}</span>\
</div>{custom_detail}",
        custom.rules.len(),
        custom.skills.len(),
        custom.plugins.len(),
        custom.hooks.len(),
        custom.sidecars.len(),
        custom.mcp_servers.len(),
    );

    let (files_mode, net_mode, thinking_mode, notif_on, keep_awake_on) = daemon
        .antigravity_settings
        .as_ref()
        .map(|s| {
            (
                s.non_workspace_file_access.as_str(),
                s.internet_access.as_str(),
                s.thinking_level.as_str(),
                s.notifications_enabled,
                s.keep_awake,
            )
        })
        .unwrap_or(("ask", "ask", "high", true, false));

    let operator_forms = if is_operator {
        format!(
            "<div class=\"grid grid-2 card-spacer\">\
<div><h4>Chat &amp; Workflows Canvas</h4>\
<form method=\"post\" action=\"/workspace/daemon/fork\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"session_id\" value=\"active\" placeholder=\"session_id\">\
<input type=\"text\" name=\"workflow\" placeholder=\"/plan /fast /goal /grill-me /teamwork /boost /compact\">\
<input type=\"text\" name=\"mention\" placeholder=\"@file @conv: @term: @rule: @mcp:\">\
<button class=\"btn\" type=\"submit\">Fork / Launch</button></form>\
<form method=\"post\" action=\"/workspace/daemon/question/answer\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"question\" value=\"Select verification mode\" placeholder=\"Question\">\
<select name=\"mode\"><option value=\"single\">single-select</option><option value=\"multi\">multi-select</option></select>\
<label><input type=\"checkbox\" name=\"option\" value=\"strict\"> strict</label>\
<label><input type=\"checkbox\" name=\"option\" value=\"sandbox\"> sandbox</label>\
<input type=\"text\" name=\"custom_answer\" placeholder=\"Custom answer (optional)\">\
<button class=\"btn\" type=\"submit\">Submit Answer</button></form></div>\
<div><h4>Isolated Browser Worker</h4>\
<form method=\"post\" action=\"/workspace/daemon/browser/open\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<button class=\"btn\" type=\"submit\">Open Profile</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/navigate\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"url\" value=\"https://example.com\" placeholder=\"https://...\">\
<button class=\"btn\" type=\"submit\">Navigate (Vault-Blocked)</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/snapshot\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Snapshot @eN</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/act\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<input type=\"text\" name=\"target\" value=\"@e1\" placeholder=\"@eN\">\
<input type=\"number\" name=\"frame_epoch\" value=\"0\" min=\"0\" placeholder=\"epoch\">\
<input type=\"text\" name=\"action_json\" value=\"{}\" placeholder=\"action JSON\">\
<button class=\"btn\" type=\"submit\">Act on @eN</button></form></div>\
</div>\
<div class=\"grid grid-2 card-spacer\">\
<div><h4>Spawn Subagent</h4>\
<form method=\"post\" action=\"/workspace/daemon/subagents/spawn\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"type_name\" value=\"research\" placeholder=\"type\">\
<input type=\"text\" name=\"role\" value=\"Code Researcher\" placeholder=\"role\">\
<input type=\"text\" name=\"prompt\" value=\"Inspect workspace\" placeholder=\"prompt\">\
<button class=\"btn\" type=\"submit\">Spawn</button></form></div>\
<div><h4>Schedule Task</h4>\
<form method=\"post\" action=\"/workspace/daemon/schedules/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"cron_expr\" value=\"0 * * * *\" placeholder=\"cron\">\
<input type=\"text\" name=\"prompt_text\" value=\"Run checks\" placeholder=\"prompt\">\
<button class=\"btn\" type=\"submit\">Create Schedule</button></form></div>\
</div>\
<div class=\"grid grid-2 card-spacer\">\
<div><h4>/learn Studio</h4>\
<form method=\"post\" action=\"/workspace/daemon/learn/draft\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"kind\"><option value=\"rule\">rule</option><option value=\"skill\">skill</option></select>\
<input type=\"text\" name=\"slug\" value=\"team-note\" placeholder=\"slug\">\
<input type=\"text\" name=\"body\" value=\"Keep checks green.\" placeholder=\"rule or skill body\">\
<button class=\"btn\" type=\"submit\">Draft /learn</button></form>\
<form method=\"post\" action=\"/workspace/daemon/learn/apply\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"kind\"><option value=\"rule\">rule</option><option value=\"skill\">skill</option></select>\
<input type=\"text\" name=\"slug\" value=\"team-note\" placeholder=\"slug\">\
<input type=\"text\" name=\"markdown\" placeholder=\"drafted markdown\">\
<input type=\"text\" name=\"confirmed_sha256_hex\" placeholder=\"sha256 digest\">\
<button class=\"btn btn-primary\" type=\"submit\">Apply /learn</button></form></div>\
<div><h4>Antigravity Settings</h4>\
<form method=\"post\" action=\"/workspace/daemon/settings\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"preset\"><option value=\"request_review\">request_review</option><option value=\"strict\">strict</option><option value=\"proceed_in_sandbox\">proceed_in_sandbox</option><option value=\"auto\">auto</option></select>\
<select name=\"thinking_level\"><option value=\"low\">low</option><option value=\"medium\">medium</option><option value=\"high\">high</option><option value=\"xhigh\">xhigh</option></select>\
<input type=\"text\" name=\"active_model\" value=\"{}\" placeholder=\"model\">\
<label><input type=\"checkbox\" name=\"sandbox_enabled\" value=\"1\"{}> Sandbox</label>\
<label><input type=\"checkbox\" name=\"project_scoped\" value=\"1\"> Project-scoped</label>\
<button class=\"btn btn-primary\" type=\"submit\">Save ADE Settings</button></form></div>\
</div>",
            html_escape(r#"{"kind":"click"}"#),
            html_escape(ade_model),
            if daemon.sandbox_enabled {
                " checked"
            } else {
                ""
            },
        )
    } else {
        "<p class=\"badge\">Observer mode: read-only Antigravity ADE view.</p>".to_owned()
    };

    format!(
        "<section class=\"card card-spacer\" aria-label=\"Antigravity ADE Workbench\">\
<h3>Antigravity ADE Workbench</h3>\
<div class=\"audit-list\">\
<div class=\"audit-row\">\
<span class=\"badge\">Model: {}</span>\
<span class=\"badge\">Thinking: {}</span>\
<span class=\"badge\">Breaker: {}</span>\
<span class=\"badge\">Preset: {}</span>\
<span class=\"badge\">Sandbox: {}</span>\
<span class=\"badge\">Files: {}</span>\
<span class=\"badge\">Internet: {}</span>\
<span class=\"badge\">Notif: {notif_on}</span>\
<span class=\"badge\">KeepAwake: {keep_awake_on}</span>\
<span class=\"badge\">Schedules: {}</span>\
<span class=\"badge\">Subagents: {}/16</span>\
<span class=\"badge\">Customizations: {}</span>\
</div>\
{custom_summary}\
</div>\
<div class=\"grid grid-2 card-spacer\">\
<div><h4>Auxiliary Pane: Subagents</h4><div class=\"audit-list\">{subagent_rows}</div></div>\
<div><h4>Auxiliary Pane: Scheduled Tasks</h4><div class=\"audit-list\">{schedule_rows}</div></div>\
</div>\
{operator_forms}\
</section>",
        html_escape(ade_model),
        html_escape(thinking_mode),
        html_escape(ade_breaker),
        html_escape(ade_preset),
        daemon.sandbox_enabled,
        html_escape(files_mode),
        html_escape(net_mode),
        daemon.schedule_count,
        daemon.subagent_count,
        daemon.customization_count,
    )
}

/// Renders the zero-JS, strict-CSP OpenCode Full-Parity Workbench (backwards-compatible wrapper).
pub fn render_opencode_hub_html(tok: &str, cur_dir_esc: &str, is_operator: bool) -> String {
    let empty = DaemonSnapshot::default();
    render_opencode_hub_live(&empty, None, "", tok, cur_dir_esc, is_operator)
}

/// Renders the live OpenCode Full-Parity Workbench with pinned sessions, durable sessions,
/// active timeline, inline diff comments, remote machines, and 14-category Settings hub.
pub fn render_opencode_hub_live(
    daemon: &DaemonSnapshot,
    active_chat: Option<&srx_proto::ChatSessionDetailResp>,
    timeline_query: &str,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let mut provider_rows = String::new();
    for (id, cat, caps) in OPENCODE_WEB_PROVIDERS {
        provider_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            html_escape(id),
            html_escape(cat),
            html_escape(caps)
        ));
    }
    let mut settings_rows = String::new();
    for (name, desc) in OPENCODE_WEB_SETTINGS_CATEGORIES {
        settings_rows.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td>{}</td></tr>",
            html_escape(name),
            html_escape(desc)
        ));
    }
    let mut slash_rows = String::new();
    for (cmd, desc) in OPENCODE_WEB_SLASH_COMMANDS {
        slash_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(cmd),
            html_escape(desc)
        ));
    }

    let default_sid = active_chat
        .map(|d| d.session.session_id.as_str())
        .or_else(|| daemon.chat_sessions.first().map(|s| s.session_id.as_str()))
        .unwrap_or("");
    let default_sid_esc = html_escape(default_sid);

    let mut pins_html = String::new();
    for pin_id in &daemon.pinned_ids {
        let pid_esc = html_escape(pin_id);
        let controls = if is_operator {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/select\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{pid_esc}\"><button class=\"btn\" type=\"submit\">Open</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pins/move\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{pid_esc}\"><input type=\"hidden\" name=\"direction\" value=\"up\"><button class=\"btn\" type=\"submit\">Up</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pins/move\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{pid_esc}\"><input type=\"hidden\" name=\"direction\" value=\"down\"><button class=\"btn\" type=\"submit\">Down</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pins/sync\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{pid_esc}\"><input type=\"hidden\" name=\"action\" value=\"toggle\"><button class=\"btn\" type=\"submit\">Unpin</button></form>"
            )
        } else {
            String::new()
        };
        pins_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">pin</span><span class=\"plan-title\"><code>{pid_esc}</code></span></span>{controls}</div>"
        ));
    }

    let mut sessions_html = String::new();
    for s in &daemon.chat_sessions {
        let sid_esc = html_escape(&s.session_id);
        let pinned = daemon.pinned_ids.iter().any(|p| p == &s.session_id);
        let pin_lbl = if pinned { "Unpin" } else { "Pin" };
        let open_btn = format!(
            "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/select\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Open</button></form>"
        );
        let op_btns = if is_operator {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/pins/sync\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><input type=\"hidden\" name=\"action\" value=\"toggle\"><button class=\"btn\" type=\"submit\">{pin_lbl}</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/revert\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><input type=\"hidden\" name=\"phase\" value=\"undo\"><button class=\"btn\" type=\"submit\">Undo</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/revert\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><input type=\"hidden\" name=\"phase\" value=\"redo\"><button class=\"btn\" type=\"submit\">Redo</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/compact\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Compact</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/interrupt\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Interrupt</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/export\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Export</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/create\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"parent_session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Fork</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/delete\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><button class=\"btn\" type=\"submit\">Archive</button></form>"
            )
        } else {
            String::new()
        };
        let parent_html = s
            .parent_session_id
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|p| {
                format!(
                    " &middot; forked from <code>{}</code>",
                    html_escape(&p[..p.len().min(8)])
                )
            })
            .unwrap_or_default();
        sessions_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\"><code>{sid_esc}</code> ({} &middot; {}){parent_html}</span></span><div class=\"btn-row\">{open_btn}{op_btns}</div></div>",
            html_escape(&s.agent_mode),
            html_escape(&s.egress_tier),
            html_escape(&s.repo_id),
        ));
    }

    let timeline_html = if let Some(detail) = active_chat {
        let q = timeline_query.trim().to_ascii_lowercase();
        let mut items = String::new();
        for node in &detail.nodes {
            if !q.is_empty() && !node.content.to_ascii_lowercase().contains(&q) {
                continue;
            }
            let taint_tag = if node.tainted { " [tainted]" } else { "" };
            items.push_str(&format!(
                "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}{taint_tag}</span><span class=\"plan-title\">{}</span></span></div>",
                html_escape(&node.role),
                html_escape(&node.content),
            ));
        }
        if items.is_empty() {
            items.push_str("<p class=\"badge\">No matching timeline messages.</p>");
        }
        let mut inbox_html = String::new();
        for pending in detail.inbox.iter().filter(|i| !i.consumed) {
            let cancel_btn = if is_operator {
                format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/inbox/cancel\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{}\"><input type=\"hidden\" name=\"inbox_id\" value=\"{}\"><button class=\"btn\" type=\"submit\">Cancel</button></form>",
                    html_escape(&detail.session.session_id),
                    pending.inbox_id,
                )
            } else {
                String::new()
            };
            inbox_html.push_str(&format!(
                "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">pending #{} [{}]</span><span class=\"plan-title\">{}</span></span>{cancel_btn}</div>",
                pending.inbox_id,
                html_escape(&pending.mode),
                html_escape(&pending.payload_json),
            ));
        }
        format!(
            "<div class=\"card card-spacer\"><h3>Active Timeline: <code>{}</code></h3>\
<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/select\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{}\">\
<input type=\"text\" name=\"q\" value=\"{}\" placeholder=\"Find in timeline...\">\
<button class=\"btn\" type=\"submit\">Filter</button></form>{inbox_html}{items}</div>",
            html_escape(&detail.session.session_id),
            html_escape(&detail.session.session_id),
            html_escape(timeline_query),
        )
    } else {
        String::new()
    };

    let mut comments_html = String::new();
    for c in &daemon.diff_comments {
        let res_tag = if c.resolved { " [resolved]" } else { "" };
        let toggle_btn = if is_operator {
            let next_val = if c.resolved { "false" } else { "true" };
            let next_lbl = if c.resolved { "Reopen" } else { "Resolve" };
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/diff-comments/resolve\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"annotation_id\" value=\"{}\"><input type=\"hidden\" name=\"resolved\" value=\"{next_val}\"><button class=\"btn\" type=\"submit\">{next_lbl}</button></form>",
                html_escape(&c.annotation_id),
            )
        } else {
            String::new()
        };
        comments_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}:{}-{}{res_tag}</span><span class=\"plan-title\">[{}] {}</span></span>{toggle_btn}</div>",
            html_escape(&c.file_path),
            c.line_start,
            c.line_end,
            html_escape(&c.author),
            html_escape(&c.body),
        ));
    }

    let mut machines_html = String::new();
    for m in &daemon.machines {
        let rm_btn = if is_operator {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/machines/manage\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"action\" value=\"remove\"><input type=\"hidden\" name=\"label\" value=\"{}\"><input type=\"hidden\" name=\"transport\" value=\"{}\"><input type=\"hidden\" name=\"host\" value=\"{}\"><button class=\"btn\" type=\"submit\">Remove</button></form>",
                html_escape(&m.label),
                html_escape(&m.transport),
                html_escape(&m.host),
            )
        } else {
            String::new()
        };
        machines_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{} — <code>{}</code></span></span>{rm_btn}</div>",
            html_escape(&m.transport),
            html_escape(&m.label),
            html_escape(&m.host),
        ));
    }

    let mut auth_html = String::new();
    for a in &daemon.auth_accounts {
        let auth_btns = if is_operator {
            let p_esc = html_escape(&a.provider);
            let l_esc = html_escape(&a.handle_label);
            format!(
                "<div class=\"btn-row\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/auth/provider\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"action\" value=\"switch\"><input type=\"hidden\" name=\"provider\" value=\"{p_esc}\"><input type=\"hidden\" name=\"label\" value=\"{l_esc}\"><button class=\"btn\" type=\"submit\">Switch</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/auth/provider\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"action\" value=\"logout\"><input type=\"hidden\" name=\"provider\" value=\"{p_esc}\"><input type=\"hidden\" name=\"label\" value=\"{l_esc}\"><button class=\"btn\" type=\"submit\">Logout</button></form>\
</div>"
            )
        } else {
            String::new()
        };
        auth_html.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{} ({}) [{}]</span></span>{auth_btns}</div>",
            html_escape(&a.provider),
            html_escape(&a.handle_label),
            html_escape(&a.auth_kind),
            html_escape(&a.status),
        ));
    }

    let op_forms = if is_operator {
        format!(
            "<div class=\"grid grid-2\">\
<div class=\"card\">\
<h3>Chat Session &amp; Durable Inbox</h3>\
<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"agent_mode\"><option value=\"Build\">Build</option><option value=\"Plan\">Plan</option><option value=\"General\">General</option><option value=\"Explore\">Explore</option></select>\
<button class=\"btn btn-primary\" type=\"submit\">New Chat Session</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/chat/prompt\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\" for=\"oc_sid\">Session ID</label>\
<input id=\"oc_sid\" type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<label class=\"field-lbl\" for=\"oc_prompt\">Prompt</label>\
<input id=\"oc_prompt\" type=\"text\" name=\"prompt\" placeholder=\"Prompt, /command, or @file\" required>\
<div class=\"row\">\
<select name=\"delivery\"><option value=\"steer\">Steer</option><option value=\"queue\">Queue</option></select>\
<select name=\"agent_mode\"><option value=\"Build\">Build</option><option value=\"Plan\">Plan</option><option value=\"General\">General</option><option value=\"Explore\">Explore</option></select>\
<input type=\"text\" name=\"model_id\" value=\"claude-sonnet-4\" placeholder=\"model\">\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Send Prompt</button></div>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/chat/btw\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<input type=\"text\" name=\"prompt\" placeholder=\"Read-only /btw question\" required>\
<button class=\"btn\" type=\"submit\">Ask /btw</button>\
</div>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/chat/move\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<input type=\"text\" name=\"target_repo_id\" placeholder=\"Target repo ID\" required>\
<button class=\"btn\" type=\"submit\">Move Session</button>\
</div>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/chat/import\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\" for=\"oc_import\">Import Sanitized Snapshot (JSON)</label>\
<input id=\"oc_import\" type=\"text\" name=\"snapshot_json\" placeholder=\"Sanitized export JSON (&lt;= 256 KiB)\" required>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Import Sanitized Snapshot</button></div>\
</form>\
</div>\
<div class=\"card\">\
<h3>Two-Phase Revert, Compact &amp; Pin Sync</h3>\
<form method=\"post\" action=\"/workspace/daemon/chat/revert\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<select name=\"phase\"><option value=\"stage\">Stage</option><option value=\"clear\">Clear</option><option value=\"commit\">Commit</option><option value=\"undo\">Undo</option><option value=\"redo\">Redo</option></select>\
<button class=\"btn\" type=\"submit\">Run Revert</button>\
</div>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/chat/compact\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<button class=\"btn\" type=\"submit\">Compact (20% Buffer)</button>\
</div>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/pins/sync\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"session_id\" value=\"{default_sid_esc}\" placeholder=\"session-id\" required>\
<select name=\"action\"><option value=\"toggle\">Toggle Pin</option><option value=\"replace\">Replace Order</option></select>\
<button class=\"btn\" type=\"submit\">Sync Pins</button>\
</div>\
</form>\
{pins_html}\
{sessions_html}\
</div>\
</div>\
{timeline_html}\
<div class=\"grid grid-2 card-spacer\">\
<div class=\"card\">\
<h3>Inline Diff Comments ({})</h3>\
{comments_html}\
<form method=\"post\" action=\"/workspace/daemon/diff-comments/add\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<input type=\"text\" name=\"file_path\" placeholder=\"src/lib.rs\" required>\
<input type=\"text\" name=\"line_start\" value=\"1\" placeholder=\"start\">\
<input type=\"text\" name=\"line_end\" value=\"1\" placeholder=\"end\">\
</div>\
<div class=\"btn-row\">\
<input type=\"text\" name=\"body\" placeholder=\"Comment body (secret-scrubbed)\" required>\
<button class=\"btn\" type=\"submit\">Add Comment</button>\
</div>\
</form>\
</div>\
<div class=\"card\">\
<h3>Remote Machines ({})</h3>\
{machines_html}\
<form method=\"post\" action=\"/workspace/daemon/machines/manage\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<select name=\"action\"><option value=\"add\">Add</option><option value=\"remove\">Remove</option></select>\
<input type=\"text\" name=\"label\" placeholder=\"buildbox\" required>\
<select name=\"transport\"><option value=\"ssh\">ssh</option><option value=\"wsl\">wsl</option><option value=\"iroh\">iroh</option></select>\
<input type=\"text\" name=\"host\" placeholder=\"buildbox.local\" required>\
</div>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Update Machine</button></div>\
</form>\
</div>\
</div>\
<div class=\"grid grid-2 card-spacer\">\
<div class=\"card\">\
<h3>Voice Safety Gate</h3>\
<form method=\"post\" action=\"/workspace/daemon/voice/session\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{default_sid_esc}\">\
<div class=\"btn-row\">\
<input type=\"text\" name=\"transcript\" placeholder=\"Dictation transcript to check\" required>\
<button class=\"btn\" type=\"submit\">Check Voice</button>\
</div>\
</form>\
</div>\
<div class=\"card\">\
<h3>OS-Keychain Provider Refs ({})</h3>\
{auth_html}\
<form method=\"post\" action=\"/workspace/daemon/auth/provider\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<select name=\"action\"><option value=\"login\">Login Ref</option><option value=\"logout\">Logout</option><option value=\"switch\">Switch</option></select>\
<input type=\"text\" name=\"provider\" placeholder=\"openai\" required>\
<input type=\"text\" name=\"label\" value=\"default\" placeholder=\"label\">\
<input type=\"text\" name=\"keyring_ref\" placeholder=\"keychain://openai/default\">\
</div>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Update Keyring Ref</button></div>\
</form>\
</div>\
</div>",
            daemon.diff_comments.len(),
            daemon.machines.len(),
            daemon.auth_accounts.len(),
        )
    } else {
        format!(
            "{pins_html}{sessions_html}{timeline_html}{comments_html}{machines_html}\
<p class=\"badge\">Read-only Viewer session. Operator role required for chat, pin, diff-comment, and machine mutations.</p>"
        )
    };

    format!(
        "<section class=\"panel card-spacer\" aria-label=\"OpenCode Full-Parity Workbench\">\
<h2>OpenCode Workbench (Chat, Pins, Diff Comments, Machines &amp; Settings)</h2>\
<p class=\"badge\">0 B JS · strict CSP · 0 browser storage · 42 providers · 14 settings categories · 16 slash commands</p>\
<nav class=\"btn-row\" aria-label=\"Workbench Sections\">\
<a class=\"btn\" href=\"#oc-workflows\">Chat &amp; Inbox</a>\
<a class=\"btn\" href=\"#oc-settings\">Settings (14)</a>\
<a class=\"btn\" href=\"#oc-providers\">Providers (42)</a>\
<a class=\"btn\" href=\"#oc-dx\">Slash &amp; DX (16)</a>\
</nav>\
<p class=\"badge\">Session Stats: Sessions {} &middot; Pins {} &middot; Diff Comments {} &middot; Machines {} &middot; Auth Refs {}</p>\
<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/select\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"session_q\" placeholder=\"Filter sessions by id, mode, or repo...\">\
<button class=\"btn\" type=\"submit\">Filter Sessions</button>\
</form>\
<div id=\"oc-workflows\">{op_forms}</div>\
<details id=\"oc-settings\" class=\"card card-spacer\" open><summary><strong>Settings &amp; Security Hub (14 Categories)</strong></summary>\
<table class=\"code-table\"><tbody>{settings_rows}</tbody></table>\
</details>\
<details id=\"oc-providers\" class=\"card card-spacer\"><summary><strong>Curated Offline Provider Catalog (42 Providers)</strong></summary>\
<table class=\"code-table\"><tbody>{provider_rows}</tbody></table>\
</details>\
<details id=\"oc-dx\" class=\"card card-spacer\"><summary><strong>Slash Commands &amp; DX Reference (16 Commands)</strong></summary>\
<table class=\"code-table\"><tbody>{slash_rows}</tbody></table>\
</details>\
</section>\n",
        daemon.chat_sessions.len(),
        daemon.pinned_ids.len(),
        daemon.diff_comments.len(),
        daemon.machines.len(),
        daemon.auth_accounts.len(),
    )
}

/// Renders a fail-closed error page carrying the exact `SRX-WEB-E0*` code.
pub fn render_error_page(egress: EgressTier, code: &str, message: &str) -> String {
    let ic_warn = render_icon_use("warning", OpticalSize::Size20, "srx-icon-warn");
    let body = format!(
        "<div class=\"alert alert-bad\">\
<h1>{ic_warn} {}</h1>\
<p>{}</p>\
<div class=\"btn-row\"><a class=\"btn\" href=\"/\">Return to Pairing</a></div>\
</div>\n",
        html_escape(code),
        html_escape(message)
    );
    page_shell(code, egress, &body)
}

fn sanitize_dom_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "entry".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Renders a read-only `0 B JS` Sharbh Marketplace catalog page (`FF-174`).
///
/// Uses `GET /marketplace` with `<input type="text">`, zero `<input type="search">`,
/// zero inline `style=""` attributes, zero JavaScript, and inline `<details id="pkg-...">`.
pub fn render_marketplace_page(
    egress: EgressTier,
    page: Option<&MarketCatalogPage>,
    query: &str,
    class_filter: &str,
    active_shard: Option<&str>,
    error_msg: Option<&str>,
) -> String {
    let ic_pkg = render_icon_use("box", OpticalSize::Size20, "srx-icon-accent");
    let shard_input = active_shard
        .map(|s| {
            format!(
                "<input type=\"hidden\" name=\"shard\" value=\"{}\">",
                html_escape(s)
            )
        })
        .unwrap_or_default();
    let mut body = format!(
        "<section class=\"hero\">\n\
<div class=\"pills\"><span class=\"badge badge-ok\">READ-ONLY</span><span class=\"badge badge-info\">0 B JS</span><span class=\"badge\">{}</span></div>\n\
<h1>{ic_pkg} Sharbh Marketplace</h1>\n\
<p>Verified offline catalog browse over cached Sharbh Hub snapshots and digest-committed display shards.</p>\n\
</section>\n\
<section class=\"card\">\n\
<form method=\"get\" action=\"/marketplace\">\n\
{shard_input}\
<div class=\"btn-row\">\
<label class=\"sr-only\" for=\"market-q\">Query</label>\
<input id=\"market-q\" type=\"text\" name=\"q\" value=\"{}\" placeholder=\"Filter by id, class, version, or SPDX\">\
<label class=\"sr-only\" for=\"market-class\">Class</label>\
<input id=\"market-class\" type=\"text\" name=\"class\" value=\"{}\" placeholder=\"Class (e.g. skill)\">\
<button class=\"btn btn-primary\" type=\"submit\">Filter</button>\
<a class=\"btn\" href=\"/marketplace\">Reset</a>\
</div>\n\
</form>\n\
</section>\n",
        html_escape(&format!("{egress:?}")),
        html_escape(query),
        html_escape(class_filter),
    );

    if let Some(msg) = error_msg {
        body.push_str(&format!(
            "<section class=\"card card-spacer\"><div class=\"alert alert-bad\"><p>{}</p></div></section>\n",
            html_escape(msg)
        ));
    }

    let Some(cat) = page else {
        body.push_str(
            "<section class=\"card card-spacer\"><p>No verified Sharbh Hub snapshot is cached under this state directory.</p></section>\n",
        );
        return page_shell("Marketplace", egress, &body);
    };

    body.push_str(&format!(
        "<section class=\"card card-spacer\">\n\
<div class=\"pills\">\
<span class=\"badge badge-info\">snapshot v{}</span>\
<span class=\"badge\">crl epoch {}</span>\
<span class=\"badge\">tap {}</span>\
<span class=\"badge\">{} matched</span>\
<span class=\"badge\">{}</span>\
</div>\n",
        cat.snapshot_version,
        cat.revocation_epoch,
        html_escape(&cat.tap),
        cat.total_matched,
        html_escape(&cat.source),
    ));

    if !cat.shards.is_empty() {
        body.push_str("<div class=\"pills\" aria-label=\"Display shards\">");
        body.push_str("<a class=\"badge\" href=\"/marketplace\">All Verified Manifests</a>");
        for shard in &cat.shards {
            let active_cls = if active_shard == Some(shard.shard_id.as_str()) {
                "badge badge-ok"
            } else {
                "badge"
            };
            body.push_str(&format!(
                "<a class=\"{active_cls}\" href=\"/marketplace?shard={}\">{} ({} · p{})</a>",
                html_escape(&shard.shard_id),
                html_escape(&shard.shard_id),
                html_escape(&shard.facet),
                shard.page,
            ));
        }
        body.push_str("</div>\n");
    }
    body.push_str("</section>\n");

    if cat.rows.is_empty() {
        body.push_str(
            "<section class=\"card card-spacer\"><p>No catalog entries matched this filter.</p></section>\n",
        );
    } else {
        body.push_str("<section class=\"grid card-spacer\">\n");
        for row in &cat.rows {
            let status_cls = match row.status.as_str() {
                "active" => "badge-ok",
                "yanked" => "badge-warn",
                "tombstone" => "badge-bad",
                _ => "badge-info",
            };
            let tier_cls = match row.trust_tier.as_str() {
                "signed_manifest" => "badge-ok",
                "blocked" => "badge-bad",
                _ => "badge-warn",
            };
            let dom_id = sanitize_dom_slug(&row.coordinate);
            let install_html = match row.install_command.as_deref() {
                Some(cmd) => format!(
                    "<p>Install command: <code>{}</code></p>",
                    html_escape(cmd)
                ),
                None => "<p class=\"badge badge-bad\">Install disabled for revoked or blocked entry.</p>".to_owned(),
            };
            let summary_html = if row.summary.is_empty() {
                String::new()
            } else {
                format!("<p>{}</p>", html_escape(&row.summary))
            };
            body.push_str(&format!(
                "<details class=\"card\" id=\"pkg-{dom_id}\">\n\
<summary><strong>{}</strong> <span class=\"badge\">{}</span> <span class=\"badge {tier_cls}\">{}</span> <span class=\"badge {status_cls}\">{}</span> <span class=\"badge\">{}</span></summary>\n\
{summary_html}\
<dl class=\"kv\">\
<dt>coordinate</dt><dd>{}</dd>\
<dt>class</dt><dd>{}</dd>\
<dt>version</dt><dd>{}</dd>\
<dt>license_spdx</dt><dd>{}</dd>\
<dt>byte_size</dt><dd>{}</dd>\
<dt>sha256</dt><dd><code>{}</code></dd>\
</dl>\n\
{install_html}\
</details>\n",
                html_escape(&row.id),
                html_escape(&row.class),
                html_escape(&row.trust_tier),
                html_escape(&row.status),
                html_escape(&row.license_spdx),
                html_escape(&row.coordinate),
                html_escape(&row.class),
                html_escape(&row.version),
                html_escape(&row.license_spdx),
                row.byte_size,
                html_escape(&row.sha256),
            ));
        }
        body.push_str("</section>\n");
    }

    page_shell("Marketplace", egress, &body)
}

/// Renders a read-only plugin catalog panel and validated `UiSlotTree` fragments (`FF-174`, `FF-169`).
///
/// Emits escaped semantic HTML with zero `<script>` tags and zero mutation controls.
pub fn render_plugin_catalog_html(
    safe_mode: bool,
    plugins: &[srx_proto::PluginSummaryDto],
    slots: &[srx_proto::UiSlotTree],
) -> String {
    let mut out = format!(
        "<section data-panel=\"plugins\" data-safe-mode=\"{}\"><h2>Plugins ({})</h2>",
        if safe_mode { "true" } else { "false" },
        plugins.len()
    );
    if plugins.is_empty() {
        out.push_str("<p>No plugins installed.</p>");
    } else {
        out.push_str("<ul>");
        for p in plugins {
            out.push_str(&format!(
                "<li data-plugin-id=\"{}\" data-state=\"{}\" data-crl=\"{}\"><strong>{}</strong> <span>{}</span> <code>{}</code></li>",
                html_escape(&p.plugin_id),
                html_escape(p.state.as_str()),
                html_escape(p.crl_state.as_cedar_str()),
                html_escape(&p.plugin_id),
                html_escape(p.license_spdx.as_str()),
                html_escape(&p.bundle_cas_digest),
            ));
        }
        out.push_str("</ul>");
    }
    for slot in slots {
        if let Ok(rendered) = srx_kit::render_ui_slot_tree_html(slot) {
            out.push_str(&rendered);
        }
    }
    out.push_str("</section>");
    out
}

fn render_plugin_workspace_panel_html(
    safe_mode: bool,
    plugins: &[srx_proto::PluginSummaryDto],
    slots: &[srx_proto::UiSlotTree],
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let mut out = render_plugin_catalog_html(safe_mode, plugins, slots);
    if !is_operator || plugins.is_empty() {
        return out;
    }
    out.push_str("<div class=\"plugin-controls\" data-role=\"operator\">");
    for p in plugins {
        let id_esc = html_escape(&p.plugin_id);
        let digest_esc = html_escape(&p.bundle_cas_digest);
        let hidden = format!(
            "<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"plugin_id\" value=\"{id_esc}\">"
        );
        out.push_str(&format!(
            "<div class=\"plugin-control-row\" data-plugin-id=\"{id_esc}\"><span>{id_esc}</span>"
        ));
        match p.state {
            srx_proto::PluginLifecycleState::Active => {
                out.push_str(&format!(
                    "<form method=\"post\" action=\"/workspace/daemon/plugins/disable\">{hidden}<button type=\"submit\">Disable</button></form>\
<form method=\"post\" action=\"/workspace/daemon/plugins/revoke\">{hidden}<button type=\"submit\">Revoke</button></form>\
<form method=\"post\" action=\"/workspace/daemon/plugins/remove\">{hidden}<button type=\"submit\">Remove</button></form>"
                ));
            }
            srx_proto::PluginLifecycleState::Revoked
            | srx_proto::PluginLifecycleState::Quarantined => {
                out.push_str(&format!(
                    "<form method=\"post\" action=\"/workspace/daemon/plugins/remove\">{hidden}<button type=\"submit\">Remove</button></form>"
                ));
            }
            srx_proto::PluginLifecycleState::Dormant
            | srx_proto::PluginLifecycleState::PendingApproval => {
                if !safe_mode {
                    out.push_str(&format!(
                        "<form method=\"post\" action=\"/workspace/daemon/plugins/approve\">{hidden}<input type=\"hidden\" name=\"bundle_cas_digest\" value=\"{digest_esc}\"><button type=\"submit\">Approve</button></form>\
<form method=\"post\" action=\"/workspace/daemon/plugins/enable\">{hidden}<button type=\"submit\">Enable</button></form>"
                    ));
                }
                out.push_str(&format!(
                    "<form method=\"post\" action=\"/workspace/daemon/plugins/revoke\">{hidden}<button type=\"submit\">Revoke</button></form>\
<form method=\"post\" action=\"/workspace/daemon/plugins/remove\">{hidden}<button type=\"submit\">Remove</button></form>"
                ));
            }
            _ => {
                if !safe_mode {
                    out.push_str(&format!(
                        "<form method=\"post\" action=\"/workspace/daemon/plugins/enable\">{hidden}<button type=\"submit\">Enable</button></form>"
                    ));
                }
                out.push_str(&format!(
                    "<form method=\"post\" action=\"/workspace/daemon/plugins/revoke\">{hidden}<button type=\"submit\">Revoke</button></form>\
<form method=\"post\" action=\"/workspace/daemon/plugins/remove\">{hidden}<button type=\"submit\">Remove</button></form>"
                ));
            }
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    out
}

/// Renders a strictly read-only `TvKiosk` approval notice chip with zero buttons (`FF-080`, `inv-11b`).
pub fn render_tv_plugin_approval_chip_html(prompt: &srx_kit::PluginApprovalPrompt) -> String {
    let plan =
        srx_kit::plan_plugin_approval_for_surface(prompt, srx_proto::SurfaceKind::TvKiosk, false);
    let chip_text = plan.read_only_tv_chip.unwrap_or_else(|| {
        format!(
            "Approval required on mobile or CLI for {}",
            prompt.plugin_id
        )
    });
    format!(
        "<aside data-surface=\"tv-kiosk\" data-can-approve=\"false\"><span>{}</span> <small>{}</small></aside>",
        html_escape(&chip_text),
        html_escape(&plan.action_hint),
    )
}

fn is_unsafe_iframe_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Renders a strictly sandboxed `MCP Apps` (`ui://`) iframe element (`v0.3.0`, `FF-106`).
pub fn render_sandboxed_plugin_iframe_html(
    manifest: &srx_proto::McpAppManifest,
    plugin_active: bool,
    plugin_revoked: bool,
) -> Result<String, crate::WebError> {
    if plugin_revoked {
        return Err(crate::WebError::Forbidden(
            "revoked plugin cannot render ui:// iframe".to_owned(),
        ));
    }
    if !plugin_active {
        return Err(crate::WebError::Forbidden(
            "inactive plugin cannot render ui:// iframe".to_owned(),
        ));
    }
    if manifest.mcp_server_id.is_empty()
        || manifest.mcp_server_id.len() > 128
        || manifest.mcp_server_id.chars().any(is_unsafe_iframe_char)
    {
        return Err(crate::WebError::BadRequest(
            "mcp_server_id is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    if manifest.title.trim().is_empty()
        || manifest.title.len() > 128
        || manifest.title.chars().any(is_unsafe_iframe_char)
    {
        return Err(crate::WebError::BadRequest(
            "widget title is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    let max_frame = srx_kit::MAX_WIDGET_FRAME_BYTES as u32;
    if manifest.max_payload_bytes == 0 || manifest.max_payload_bytes > max_frame {
        return Err(crate::WebError::BadRequest(format!(
            "max_payload_bytes must be in 1..={max_frame}"
        )));
    }
    let uri = manifest.widget_uri.as_str();
    let Some(rest) = uri.strip_prefix("ui://") else {
        return Err(crate::WebError::BadRequest(
            "widget_uri must use the ui:// scheme".to_owned(),
        ));
    };
    if uri.len() > 256
        || rest.is_empty()
        || uri
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe_iframe_char(c))
        || uri.bytes().any(|b| matches!(b, b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(crate::WebError::BadRequest(
            "widget_uri is invalid or contains forbidden characters".to_owned(),
        ));
    }
    let lower = uri.to_ascii_lowercase();
    for bad in ["%2e", "%2f", "%5c", "%00", "%25", "%0a", "%0d"] {
        if lower.contains(bad) {
            return Err(crate::WebError::BadRequest(format!(
                "widget_uri contains forbidden escape '{bad}'"
            )));
        }
    }
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(crate::WebError::BadRequest(
            "widget_uri contains empty or traversal segment".to_owned(),
        ));
    }

    Ok(format!(
        "<iframe data-plugin-widget=\"true\" data-server=\"{}\" src=\"{}\" title=\"{}\" sandbox=\"allow-scripts\" referrerpolicy=\"no-referrer\" csp=\"default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'\"></iframe>",
        html_escape(&manifest.mcp_server_id),
        html_escape(uri),
        html_escape(&manifest.title),
    ))
}

/// Pure-data summary rendered by [`render_delta_thread_page`] (`0 B JS`, strict CSP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaWebSummary {
    pub workspace_name: String,
    pub zed_settings_loaded: bool,
    pub base_keymap: String,
    pub layout_style: String,
    pub theme_mode: String,
    pub tab_size: usize,
    pub relative_line_numbers: bool,
    pub stripped_unsafe_keys: Vec<String>,
    pub thread_id: String,
    pub active_worktree: String,
    pub daemon_connected: bool,
    pub worktree_count: usize,
    pub op_count: usize,
    pub worktrees: Vec<String>,
    pub recent_ops: Vec<String>,
    pub open_comments: Vec<String>,
}

/// Renders the strictly read-only zero-JS `/delta` thread and Zed workspace view.
pub fn render_delta_thread_page(egress: EgressTier, summary: &DeltaWebSummary) -> String {
    let stripped_html = if summary.stripped_unsafe_keys.is_empty() {
        "<span class=\"badge badge-ok\">0 unsafe keys stripped</span>".to_owned()
    } else {
        let items: Vec<String> = summary
            .stripped_unsafe_keys
            .iter()
            .map(|k| format!("<li><code>{}</code></li>", html_escape(k)))
            .collect();
        format!(
            "<p class=\"badge badge-warn\">Stripped unsafe keys ({}):</p><ul>{}</ul>",
            items.len(),
            items.join("")
        )
    };
    let settings_badge = if summary.zed_settings_loaded {
        "<span class=\"badge badge-ok\">.zed/settings.json loaded (passive)</span>"
    } else {
        "<span class=\"badge badge-info\">Default Zed settings active</span>"
    };
    let daemon_badge = if summary.daemon_connected {
        format!(
            "<span class=\"badge badge-ok\">srxd connected ({} worktrees, {} ops)</span>",
            summary.worktree_count, summary.op_count
        )
    } else {
        "<span class=\"badge badge-info\">Offline snapshot (no live srxd)</span>".to_owned()
    };
    let worktrees_html = if summary.worktrees.is_empty() {
        "<p class=\"muted\">No virtual worktrees reported.</p>".to_owned()
    } else {
        let items: Vec<String> = summary
            .worktrees
            .iter()
            .map(|w| format!("<li><code>{}</code></li>", html_escape(w)))
            .collect();
        format!("<ul>{}</ul>", items.join(""))
    };
    let ops_html = if summary.recent_ops.is_empty() {
        "<p class=\"muted\">No causal operations recorded yet.</p>".to_owned()
    } else {
        let items: Vec<String> = summary
            .recent_ops
            .iter()
            .map(|o| format!("<li><code>{}</code></li>", html_escape(o)))
            .collect();
        format!("<ul>{}</ul>", items.join(""))
    };
    let comments_html = if summary.open_comments.is_empty() {
        "<p class=\"muted\">No open review comments.</p>".to_owned()
    } else {
        let items: Vec<String> = summary
            .open_comments
            .iter()
            .map(|c| format!("<li>{}</li>", html_escape(c)))
            .collect();
        format!("<ul>{}</ul>", items.join(""))
    };
    let body = format!(
        "<header class=\"topbar\"><strong>Sharbh Delta Thread</strong> \
<span class=\"badge\">Read-Only</span> \
<span class=\"badge badge-ok\">Zero delta.dev / zed.dev cloud</span> \
<nav><a href=\"/\">Workspace</a> &middot; <a href=\"/marketplace\">Marketplace</a></nav></header>\n\
<section class=\"card\">\n\
<h1>{} — Delta Thread &amp; Zed Workspace View</h1>\n\
<p>{settings_badge} {daemon_badge}</p>\n\
<dl class=\"kv\">\
<dt>thread_id</dt><dd><code>{}</code></dd>\
<dt>active_worktree</dt><dd><code>{}</code></dd>\
<dt>base_keymap</dt><dd>{}</dd>\
<dt>layout_style</dt><dd>{}</dd>\
<dt>theme_mode</dt><dd>{}</dd>\
<dt>tab_size</dt><dd>{}</dd>\
<dt>relative_line_numbers</dt><dd>{}</dd>\
</dl>\n\
{stripped_html}\n\
<h2>Virtual Worktrees</h2>\n\
{worktrees_html}\n\
<h2>Recent Causal Operations</h2>\n\
{ops_html}\n\
<h2>Open Review Comments</h2>\n\
{comments_html}\n\
<p>Read-only over paired <code>srxd</code>. Mutations are rejected on <code>/delta</code>.</p>\n\
</section>\n",
        html_escape(&summary.workspace_name),
        html_escape(&summary.thread_id),
        html_escape(&summary.active_worktree),
        html_escape(&summary.base_keymap),
        html_escape(&summary.layout_style),
        html_escape(&summary.theme_mode),
        summary.tab_size,
        summary.relative_line_numbers,
    );
    page_shell("Delta Thread", egress, &body)
}

/// Renders the `/editor` shell that mounts the `wasm32` editor island with zero browser storage.
pub fn render_editor_island_page(egress: EgressTier, rel_path: Option<&str>) -> String {
    let target = html_escape(rel_path.unwrap_or("scratch.txt"));
    let posture = match egress {
        EgressTier::AirgapLocal => "AIRGAP:LOCAL",
        EgressTier::LanVpnMesh => "LAN/VPN",
        EgressTier::InternetRelay => "RELAY",
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\" />\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\
<title>Sharbh Web Editor</title><link rel=\"stylesheet\" href=\"/app.css\" /></head>\
<body><main id=\"srx-editor-root\" data-island=\"srx-editor-wasm\" data-path=\"{target}\" data-egress=\"{posture}\">\
<header><h1>Sharbh Editor</h1><span class=\"badge\">{posture}</span></header>\
<p>Zero browser persistent storage (INV-SURF-06, FF-185). Document CSP active.</p>\
<p>Target: <code>{target}</code></p>\
<nav aria-label=\"Workspace navigation\"><a href=\"/\">Home</a> <a href=\"/diff\">Diff</a> <a href=\"/plan\">Plan</a> <a href=\"/?mode=tv\">TV Wallboard</a></nav>\
</main></body></html>"
    )
}

#[cfg(test)]
mod plugin_ui_tests {
    use super::*;
    use srx_kit::{PluginApprovalBuckets, PluginApprovalPrompt};
    use srx_proto::{
        PluginCrlState, PluginLifecycleState, PluginSummaryDto, TrustRank, UiSlotNode, UiSlotTree,
    };

    #[test]
    fn renders_escaped_plugin_catalog_and_readonly_tv_chip() {
        let plugins = vec![PluginSummaryDto {
            plugin_id: "acme/<lint>".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            scope: "UserGlobal".to_owned(),
            state: PluginLifecycleState::Active,
            trust_rank: TrustRank::VerifiedArtifact,
            license_spdx: "MIT".to_owned(),
            source_uri: "file:///tmp/lint".to_owned(),
            tap_id: None,
            crl_state: PluginCrlState::UnboundLocal,
        }];
        let slots = vec![UiSlotTree {
            schema_version: 1,
            plugin_id: "acme/lint".to_owned(),
            slot_id: "status".to_owned(),
            title: "Status".to_owned(),
            nodes: vec![UiSlotNode::Text("<script>evil()</script>".to_owned())],
        }];
        let catalog = render_plugin_catalog_html(true, &plugins, &slots);
        assert!(catalog.contains("data-safe-mode=\"true\""));
        assert!(!catalog.contains("<script>"));
        assert!(catalog.contains("acme/&lt;lint&gt;"));

        let prompt = PluginApprovalPrompt {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::Fresh,
            publisher_age_summary: "72h+".to_owned(),
            buckets: PluginApprovalBuckets::default(),
        };
        let chip = render_tv_plugin_approval_chip_html(&prompt);
        assert!(chip.contains("data-can-approve=\"false\""));
        assert!(!chip.contains("<button"));
    }

    #[test]
    fn renders_zero_js_ssr_plugin_controls_for_operator_only() {
        let mk = |id: &str, state: PluginLifecycleState| PluginSummaryDto {
            plugin_id: id.to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            scope: "UserGlobal".to_owned(),
            state,
            trust_rank: TrustRank::VerifiedArtifact,
            license_spdx: "Apache-2.0".to_owned(),
            source_uri: "file:///tmp/plug".to_owned(),
            tap_id: None,
            crl_state: PluginCrlState::Fresh,
        };
        let active = vec![mk("acme/active", PluginLifecycleState::Active)];
        let dormant = vec![mk("acme/dormant", PluginLifecycleState::Dormant)];
        let pending = vec![mk("acme/pending", PluginLifecycleState::PendingApproval)];
        let disabled = vec![mk("acme/disabled", PluginLifecycleState::Disabled)];
        let revoked = vec![mk("acme/revoked", PluginLifecycleState::Revoked)];
        let quarantined = vec![mk("acme/quar", PluginLifecycleState::Quarantined)];

        for items in [&active, &dormant, &pending] {
            let obs = render_plugin_workspace_panel_html(false, items, &[], "tok", "", false);
            assert!(!obs.contains("<form"));
            assert!(!obs.contains("<button"));
            assert!(!obs.contains("<script"));
        }

        let op_active = render_plugin_workspace_panel_html(false, &active, &[], "tok", "", true);
        assert!(op_active.contains("action=\"/workspace/daemon/plugins/disable\""));
        assert!(op_active.contains("action=\"/workspace/daemon/plugins/revoke\""));
        assert!(op_active.contains("action=\"/workspace/daemon/plugins/remove\""));
        assert!(!op_active.contains("action=\"/workspace/daemon/plugins/enable\""));
        assert!(!op_active.contains("action=\"/workspace/daemon/plugins/approve\""));
        assert!(!op_active.contains("<script"));

        for items in [&dormant, &pending] {
            let op_html = render_plugin_workspace_panel_html(false, items, &[], "tok", "", true);
            assert!(op_html.contains("action=\"/workspace/daemon/plugins/approve\""));
            assert!(op_html.contains("name=\"bundle_cas_digest\""));
            assert!(op_html.contains("action=\"/workspace/daemon/plugins/enable\""));
            assert!(op_html.contains("action=\"/workspace/daemon/plugins/revoke\""));
            assert!(op_html.contains("action=\"/workspace/daemon/plugins/remove\""));
            assert!(!op_html.contains("<script"));

            let op_safe = render_plugin_workspace_panel_html(true, items, &[], "tok", "", true);
            assert!(!op_safe.contains("action=\"/workspace/daemon/plugins/approve\""));
            assert!(!op_safe.contains("action=\"/workspace/daemon/plugins/enable\""));
            assert!(!op_safe.contains("<script"));
        }

        let op_disabled =
            render_plugin_workspace_panel_html(false, &disabled, &[], "tok", "", true);
        assert!(op_disabled.contains("action=\"/workspace/daemon/plugins/enable\""));
        assert!(op_disabled.contains("action=\"/workspace/daemon/plugins/revoke\""));
        assert!(op_disabled.contains("action=\"/workspace/daemon/plugins/remove\""));
        assert!(!op_disabled.contains("action=\"/workspace/daemon/plugins/approve\""));
        assert!(!op_disabled.contains("<script"));

        let op_disabled_safe =
            render_plugin_workspace_panel_html(true, &disabled, &[], "tok", "", true);
        assert!(!op_disabled_safe.contains("action=\"/workspace/daemon/plugins/enable\""));
        assert!(!op_disabled_safe.contains("<script"));

        for items in [&revoked, &quarantined] {
            let html = render_plugin_workspace_panel_html(false, items, &[], "tok", "", true);
            assert!(html.contains("action=\"/workspace/daemon/plugins/remove\""));
            assert!(!html.contains("action=\"/workspace/daemon/plugins/approve\""));
            assert!(!html.contains("action=\"/workspace/daemon/plugins/enable\""));
            assert!(!html.contains("action=\"/workspace/daemon/plugins/disable\""));
            assert!(!html.contains("action=\"/workspace/daemon/plugins/revoke\""));
            assert!(!html.contains("<script"));
        }
    }

    #[test]
    fn renders_sandboxed_plugin_iframe_and_rejects_unsafe_manifests() {
        let valid = srx_proto::McpAppManifest {
            mcp_server_id: "acme/<srv>".to_owned(),
            widget_uri: "ui://acme/widget/main".to_owned(),
            title: "Widget \"<script>\"".to_owned(),
            max_payload_bytes: 8_192,
            requires_iframe: true,
            fallback_schema_ver: 1,
        };
        let html = match render_sandboxed_plugin_iframe_html(&valid, true, false) {
            Ok(s) => s,
            Err(e) => panic!("expected valid iframe HTML: {e}"),
        };
        assert!(html.contains("sandbox=\"allow-scripts\""));
        assert!(!html.contains("allow-same-origin"));
        assert!(!html.contains("allow-forms"));
        assert!(!html.contains("allow-popups"));
        assert!(!html.contains("allow-top-navigation"));
        assert!(html.contains("acme/&lt;srv&gt;"));
        assert!(!html.contains("<script>"));

        assert!(matches!(
            render_sandboxed_plugin_iframe_html(&valid, false, false),
            Err(crate::WebError::Forbidden(_))
        ));
        assert!(matches!(
            render_sandboxed_plugin_iframe_html(&valid, true, true),
            Err(crate::WebError::Forbidden(_))
        ));

        for bad_uri in [
            "javascript:alert(1)",
            "https://evil.example/frame",
            "ui://acme/../escape",
            "ui://acme/%2e%2e/escape",
        ] {
            let mut m = valid.clone();
            m.widget_uri = bad_uri.to_owned();
            assert!(
                matches!(
                    render_sandboxed_plugin_iframe_html(&m, true, false),
                    Err(crate::WebError::BadRequest(_))
                ),
                "expected BadRequest for '{bad_uri}'"
            );
        }

        let mut oversize = valid;
        oversize.max_payload_bytes = (srx_kit::MAX_WIDGET_FRAME_BYTES as u32) + 1;
        assert!(matches!(
            render_sandboxed_plugin_iframe_html(&oversize, true, false),
            Err(crate::WebError::BadRequest(_))
        ));
    }
}

#[cfg(test)]
mod wave2_ui_tests {
    use super::*;
    use crate::daemon::DaemonSnapshot;
    use crate::security::WebSessionSummary;
    use crate::workspace::WorkspacePlanBoard;
    use srx_proto::{EgressTier, PendingApprovalRecord};

    fn sample_session() -> WebSessionSummary {
        WebSessionSummary {
            session_token: "tok-1".to_owned(),
            sas_code: "123456".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999_999,
            gpu_backend: "CPU".to_owned(),
            theme_family: "sharbh".to_owned(),
        }
    }

    #[test]
    fn app_css_emits_shulni_tokens_focus_ring_and_oled_zero_shadow() {
        let css = build_app_css();
        for needle in [
            "--syn-attr:",
            "--syn-tag:",
            "--syn-doc:",
            ".tok-attr",
            ".tok-tag",
            ".tok-doc",
            ":focus-visible",
            ".approval-capsule-active",
            ":root:has(#fam-shunya:checked):not(:has(#mode-day:checked)) body { background: var(--bg); }",
            "--shadow-card: none;",
            "scroll-padding-top: 72px;",
            "scroll-margin-top: 72px;",
            "min-height: 24px; min-width: 24px;",
            "@media (pointer: coarse)",
            "container-type: inline-size;",
            "@container (max-width: 520px)",
        ] {
            assert!(css.contains(needle), "missing CSS fragment: {needle}");
        }
        let Some(shunya_pos) = css.find(":root:has(#fam-shunya:checked) {") else {
            panic!("shunya selector missing");
        };
        let Some(shunya_len) = css[shunya_pos..].find('}') else {
            panic!("shunya block unclosed");
        };
        assert!(css[shunya_pos..shunya_pos + shunya_len].contains("--shadow-card: none;"));
        let Some(hc_pos) = css.find(":root:has(#fam-hc:checked) {") else {
            panic!("hc selector missing");
        };
        let Some(hc_len) = css[hc_pos..].find('}') else {
            panic!("hc block unclosed");
        };
        assert!(css[hc_pos..hc_pos + hc_len].contains("--shadow-card: none;"));
    }

    #[test]
    fn workspace_shell_renders_zero_js_fx_morph_popover_and_tv_omits_it() {
        let css = build_app_css();
        for needle in [
            ".morph-pop",
            "#morph-f0:checked",
            "#morph-f1:checked",
            "#morph-f2:checked",
            "#morph-f3:checked",
            "#morph-f4:checked",
            "prefers-reduced-motion",
            "#cvd-safe:checked",
        ] {
            assert!(css.contains(needle), "missing morph CSS fragment: {needle}");
        }

        let html = render_pairing_page(EgressTier::AirgapLocal, true, "0011223344556677", None, 0);
        assert!(html.contains("name=\"srx-morph\""));
        assert!(html.contains("popover=\"auto\""));
        assert!(html.contains("popovertarget=\"srx-morph-pop\""));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("style=\""));

        let daemon = DaemonSnapshot::default();
        let board = WorkspacePlanBoard::default();
        let tv_html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::AirgapLocal,
            workspace_label: "sharbh",
            active_sessions: 1,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(!tv_html.contains("srx-morph-pop"));
        assert!(!tv_html.contains("name=\"srx-morph\""));
    }

    #[test]
    fn workspace_page_renders_non_stealing_approval_beacon_only_when_pending() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let mut daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };

        let empty_html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: None,
            highlight_line: None,
            diff_view: None,
            search_query: "",
            search_scope_dir: false,
            search_hits: &[],
            plan_board: &board,
            daemon: &daemon,
            active_session_output: None,
            worktree_diff: None,
            audit_events: &[],
            probe_form: &probe,
            decision: None,
            minted_invite: None,
            notice: None,
        });
        assert!(!empty_html.contains("data-approval-beacon=\"true\""));
        assert!(!empty_html.contains("approval-capsule-active"));
        assert!(empty_html.contains("id=\"srx-approvals\""));
        assert!(!empty_html.contains("<script"));
        assert!(!empty_html.contains("style=\""));

        daemon.approvals.push(PendingApprovalRecord {
            id: "ap-1".to_owned(),
            session_id: Some("sess-1".to_owned()),
            title: "Run cargo test".to_owned(),
            scope: "shell".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
        });
        let pending_html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: None,
            highlight_line: None,
            diff_view: None,
            search_query: "",
            search_scope_dir: false,
            search_hits: &[],
            plan_board: &board,
            daemon: &daemon,
            active_session_output: None,
            worktree_diff: None,
            audit_events: &[],
            probe_form: &probe,
            decision: None,
            minted_invite: None,
            notice: None,
        });
        assert!(pending_html.contains("data-approval-beacon=\"true\""));
        assert!(pending_html.contains("href=\"#srx-approvals\""));
        assert!(pending_html.contains("Approval Pending (1)"));
        assert!(pending_html.contains("approval-capsule-active"));
        assert!(!pending_html.contains("<script"));
        assert!(!pending_html.contains("style=\""));
    }

    #[test]
    fn workspace_renders_ambient_usage_gauge_and_risk_sorted_autofold_diffs() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            connected: true,
            usage_summary: Some(srx_proto::UsageSummaryResp {
                active_model: "local".to_owned(),
                prompt_tokens: 10_000,
                completion_tokens: 2_500,
                total_usd_micros: 450_000,
                task_usd_cap_micros: 500_000,
                campaign_usd_cap_micros: 2_000_000,
                active_sessions: 1,
                active_schedules: 0,
                circuit_breaker_state: "open".to_owned(),
            }),
            ..DaemonSnapshot::default()
        };
        let wd = WorktreeDiffResp {
            worktree_id: "wt-1".to_owned(),
            diff_utf8: "\
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1 +1 @@
+version = \"1\"
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -1 +1 @@
+fn main() {}
diff --git a/policies/auth.cedar b/policies/auth.cedar
--- a/policies/auth.cedar
+++ b/policies/auth.cedar
@@ -1 +1 @@
+permit(principal, action, resource);
"
            .to_owned(),
            truncated: false,
        };
        let html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: None,
            highlight_line: None,
            diff_view: None,
            search_query: "",
            search_scope_dir: false,
            search_hits: &[],
            plan_board: &board,
            daemon: &daemon,
            active_session_output: None,
            worktree_diff: Some(&wd),
            audit_events: &[],
            probe_form: &probe,
            decision: None,
            minted_invite: None,
            notice: None,
        });

        assert!(html.contains("badge badge-warn"));
        assert!(html.contains("12.5k tok · $0.45/$0.50 [OPEN]"));
        let Some(pos_cedar) = html.find("policies/auth.cedar") else {
            panic!("missing high-risk cedar section");
        };
        let Some(pos_main) = html.find("src/main.rs") else {
            panic!("missing normal src/main.rs section");
        };
        let Some(pos_lock) = html.find("Cargo.lock") else {
            panic!("missing boilerplate Cargo.lock fold");
        };
        assert!(pos_cedar < pos_main && pos_main < pos_lock);
        assert!(html.contains("[HIGH]"));
        assert!(html.contains("<details class=\"diff-fold\">"));
        assert!(html.contains("[AUTO-FOLD]"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
    }

    #[test]
    fn thread_hub_renders_full_t3_forms_pending_approvals_and_settings() {
        let mut daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        daemon.paired_devices.push(srx_proto::PairedDeviceRecord {
            id: "dev-pending".to_owned(),
            surface: "mobile".to_owned(),
            ticket_code: "654321".to_owned(),
            revoked: false,
            approved: false,
            created_ns: 1,
            expires_ns: 99,
        });
        daemon.threads.push(srx_proto::ThreadRecord {
            id: "thr-1".to_owned(),
            title: "Refactor auth".to_owned(),
            provider: "claude".to_owned(),
            model: "default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: Some("wt-1".to_owned()),
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 2,
            queued_count: 1,
            created_ns: 1,
            updated_ns: 2,
        });
        daemon.worktrees.push(srx_proto::WorktreeRecord {
            id: "wt-1".to_owned(),
            slug: "auth-wt".to_owned(),
            path: "/tmp/wt".to_owned(),
            branch: "feat/auth".to_owned(),
            base_ref: "main".to_owned(),
            card_state: WorktreeCardState::InProgress,
            created_ns: 1,
            updated_ns: 2,
        });
        daemon
            .thread_checkpoints
            .push(srx_proto::ThreadCheckpointRecord {
                id: "cp-1".to_owned(),
                thread_id: "thr-1".to_owned(),
                turn_index: 2,
                label: "pre-refactor".to_owned(),
                tree_oid: "0123456789abcdef".to_owned(),
                diff_summary: "2 files changed".to_owned(),
                created_ns: 10,
                reverted: false,
            });
        daemon.thread_queue.push(srx_proto::ThreadQueueItem {
            id: "q-1".to_owned(),
            thread_id: "thr-1".to_owned(),
            mode: srx_proto::ThreadQueueMode::Steer,
            prompt: "Keep public traits stable".to_owned(),
            delivered: false,
            created_ns: 11,
        });
        daemon.usage_summary = Some(srx_proto::UsageSummaryResp {
            active_model: "claude-sonnet".to_owned(),
            prompt_tokens: 1200,
            completion_tokens: 340,
            total_usd_micros: 125_000,
            task_usd_cap_micros: 5_000_000,
            campaign_usd_cap_micros: 20_000_000,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "Closed".to_owned(),
        });
        let html = render_thread_hub_html(&daemon, EgressTier::AirgapLocal, "tok-1", "", true);
        assert!(html.contains("/workspace/daemon/pair/approve"));
        assert!(html.contains("/workspace/daemon/thread/model"));
        assert!(html.contains("/workspace/daemon/thread/queue"));
        assert!(html.contains("/workspace/daemon/thread/handoff"));
        assert!(html.contains("/workspace/daemon/thread/checkpoint"));
        assert!(html.contains("/workspace/daemon/thread/revert"));
        assert!(html.contains("/workspace/daemon/thread/archive"));
        assert!(html.contains("/workspace/daemon/worktree/commit"));
        assert!(html.contains("/workspace/daemon/worktree/pr-draft"));
        assert!(html.contains("Push blocked (AirgapLocal)"));
        assert!(!html.contains("/workspace/daemon/worktree/push"));
        assert!(html.contains("0123456789abcdef"));
        assert!(html.contains("pre-refactor"));
        assert!(html.contains("Keep public traits stable"));
        assert!(html.contains("BYO Model: claude-sonnet"));
        assert!(html.contains("1200 in / 340 out"));
        assert!(html.contains("127.0.0.1:3773"));
        assert!(html.contains("Untrusted t3.json Hooks: Blocked"));
        assert!(html.contains("Save T3 Settings"));
        assert!(html.contains("/workspace/daemon/settings"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
        daemon.antigravity_settings = Some(srx_proto::AntigravitySettingsDto {
            default_thread_provider: "codex".to_owned(),
            default_thread_env_mode: "local".to_owned(),
            default_prompt_delivery: "queue".to_owned(),
            control_plane_port: 4773,
            control_plane_port_offset: 5,
            show_byo_quota_telemetry: false,
            ..srx_proto::AntigravitySettingsDto::default()
        });
        let tuned_html = render_thread_hub_html(&daemon, EgressTier::LanVpnMesh, "tok-1", "", true);
        assert!(tuned_html.contains("127.0.0.1:4778"));
        assert!(tuned_html.contains("Default Provider: codex"));
        assert!(tuned_html.contains("Default Env: local"));
        assert!(tuned_html.contains("Prompt Mode: queue"));
        assert!(!tuned_html.contains("BYO Model: claude-sonnet"));
        let lan_html = render_thread_hub_html(&daemon, EgressTier::LanVpnMesh, "tok-1", "", true);
        assert!(lan_html.contains("/workspace/daemon/worktree/push"));
        let obs_html = render_thread_hub_html(&daemon, EgressTier::LanVpnMesh, "tok-1", "", false);
        assert!(!obs_html.contains("Save T3 Settings"));
        assert!(!obs_html.contains("/workspace/daemon/thread/queue"));
        assert!(!obs_html.contains("/workspace/daemon/worktree/commit"));
        assert!(!obs_html.contains("/workspace/daemon/worktree/push"));
        assert!(obs_html.contains("pending approval"));
    }

    #[test]
    fn posture_badges_enforce_airgap_override_and_tv_wallboard_stays_read_only() {
        let active_ble = ProximitySurfaceView::active(1_800, None);
        let local_airgap =
            AirgapSurfaceView::from_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Clear);
        let local_html =
            render_posture_badges_html(EgressTier::AirgapLocal, &local_airgap, &active_ble);
        assert!(local_html.contains("AIRGAP:LOCAL"));
        assert!(!local_html.contains("BLE:ACTIVE"));

        let lan_airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let mismatch_html =
            render_posture_badges_html(EgressTier::AirgapLocal, &lan_airgap, &active_ble);
        assert!(mismatch_html.contains("AIRGAP:LOCAL"));
        assert!(!mismatch_html.contains("BLE:ACTIVE"));

        let active_html =
            render_posture_badges_html(EgressTier::LanVpnMesh, &lan_airgap, &active_ble);
        assert!(active_html.contains("LAN:MESH"));
        assert!(active_html.contains("BLE:ACTIVE"));
        assert!(active_html.contains("0x2A00"));

        let daemon = DaemonSnapshot {
            connected: true,
            status_message: "live".to_owned(),
            airgap_view: lan_airgap,
            proximity_view: active_ble,
            ..DaemonSnapshot::default()
        };
        let board = WorkspacePlanBoard {
            epics: Vec::new(),
            tasks: Vec::new(),
        };
        let tv_html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::LanVpnMesh,
            workspace_label: "sharbh",
            active_sessions: 1,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(tv_html.contains("LAN:MESH"));
        assert!(tv_html.contains("BLE:ACTIVE"));
        assert!(!tv_html.contains("<form"));
        assert!(!tv_html.contains("<script"));

        let suppressed_card = render_proximity_disclosure_card_html(
            EgressTier::AirgapLocal,
            &daemon.airgap_view,
            &daemon.proximity_view,
        );
        assert!(suppressed_card.is_empty());

        let active_ble_tel = daemon.proximity_view.clone().with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            5,
            2,
            3,
            1,
        );
        let active_card = render_proximity_disclosure_card_html(
            EgressTier::LanVpnMesh,
            &daemon.airgap_view,
            &active_ble_tel,
        );
        assert!(active_card.contains("Proximity Mesh Disclosures (BLE:ACTIVE)"));
        assert!(active_card.contains("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1"));
        assert!(active_card.contains("0x2A00"));
        assert!(active_card.contains("Bluetooth controller"));
        assert!(active_card.contains("TTL remaining: 1800s"));
        assert!(active_card.contains("srx bundle export --change &lt;id&gt;"));
        assert!(!active_card.contains("<form"));
        assert!(!active_card.contains("<script"));
    }

    #[test]
    fn mesh_status_badge_and_card_obey_airgap_override_and_escape_html() {
        let banner = srx_kit::MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![srx_kit::MeshPeerBadge {
                peer_short_id: "<script>alert(1)</script>".to_owned(),
                trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("mesh".to_owned()),
            }],
        };

        assert!(render_mesh_status_badge_html(EgressTier::AirgapLocal, &banner).is_empty());
        assert!(render_mesh_status_card_html(EgressTier::AirgapLocal, &banner).is_empty());

        let badge = render_mesh_status_badge_html(EgressTier::LanVpnMesh, &banner);
        assert!(badge.contains("MESH:1P"));
        assert!(badge.contains("badge-info"));

        let card = render_mesh_status_card_html(EgressTier::LanVpnMesh, &banner);
        assert!(card.contains("Compute &amp; Inference Mesh (MESH:1P)"));
        assert!(card.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!card.contains("<script"));
        assert!(!card.contains("<form"));

        let board = WorkspacePlanBoard::default();
        let daemon = DaemonSnapshot {
            connected: true,
            mesh_banner: banner,
            ..DaemonSnapshot::default()
        };
        let tv_lan = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::LanVpnMesh,
            workspace_label: "sharbh",
            active_sessions: 1,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(tv_lan.contains("MESH:1P"));
        assert!(!tv_lan.contains("<form"));
        assert!(!tv_lan.contains("<script"));

        let tv_airgap = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::AirgapLocal,
            workspace_label: "sharbh",
            active_sessions: 1,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(!tv_airgap.contains("MESH:"));
        assert!(!tv_airgap.contains("<form"));
        assert!(!tv_airgap.contains("<script"));
    }

    #[test]
    fn tv_wallboard_renders_read_only_thread_hub_without_forms() {
        let board = WorkspacePlanBoard::default();
        let mut daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        daemon.threads.push(srx_proto::ThreadRecord {
            id: "thr-tv-1".to_owned(),
            title: "Auth migration".to_owned(),
            provider: "claude".to_owned(),
            model: "default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 3,
            queued_count: 1,
            created_ns: 1,
            updated_ns: 2,
        });
        let html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::AirgapLocal,
            workspace_label: "sharbh",
            plan_board: &board,
            daemon: &daemon,
            active_sessions: 1,
            refresh_secs: None,
            focus_tile: 1,
            disconnected_secs: 0,
            oled_minute_tick: 0,
        });
        assert!(html.contains("Thread Hub"));
        assert!(html.contains("Auth migration"));
        assert!(html.contains("claude/default"));
        assert!(html.contains("Threads"));
        assert!(!html.to_ascii_lowercase().contains("<form"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("style=\""));
    }

    #[test]
    fn workspace_page_renders_skip_link_shortcut_drawer_and_file_diff_risk_badge() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let daemon = DaemonSnapshot::default();
        let probe = PolicyProbeInput::default();
        let diff_view = WorkspaceDiffView {
            path_a: "policies/main.cedar".to_owned(),
            path_b: "src/lib.rs".to_owned(),
            added: 1,
            removed: 0,
            truncated: false,
            lines: vec![crate::workspace::WorkspaceDiffLine {
                kind: DiffLineKind::Added,
                old_line: None,
                new_line: Some(1),
                text: "permit(principal);".to_owned(),
            }],
        };
        let html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: None,
            highlight_line: None,
            diff_view: Some(&diff_view),
            search_query: "",
            search_scope_dir: false,
            search_hits: &[],
            plan_board: &board,
            daemon: &daemon,
            active_session_output: None,
            worktree_diff: None,
            audit_events: &[],
            probe_form: &probe,
            decision: None,
            minted_invite: None,
            notice: None,
        });

        assert!(html.contains("class=\"skip-link\""));
        assert!(html.contains("href=\"#ws-main\""));
        assert!(html.contains("id=\"ws-main\""));
        assert!(html.contains("class=\"ws-kbd-drawer\""));
        assert!(html.contains("<span class=\"badge badge-bad\">[HIGH]</span>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
    }
}
