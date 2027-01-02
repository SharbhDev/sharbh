//! Pure-Rust HTML + CSS workspace UI for `app.sharbh.dev` and loopback `srx web serve`.
//!
//! Ships `0 B` JavaScript, zero inline `style=""` attributes, zero cookies, auto dark/light mode,
//! and all 10 symmetric Sharbh Trinity families + High Contrast sourced directly from `srx-icons`.

use crate::daemon::{DaemonSnapshot, sanitize_terminal_output};
use crate::highlight::highlight_line;
use crate::market::MarketCatalogPage;
use crate::security::{
    WebAuditEvent, WebSessionSummary, theme_ref_family_slug, validate_theme_slug,
};
use crate::workspace::{
    DiffLineKind, WorkspaceDiffView, WorkspaceEntry, WorkspaceFileView, WorkspacePlanBoard,
    WorkspaceSearchHit, parent_rel_dir,
};
use srx_icons::theme::{Rgba8, ThemeFamily, ThemeId, ThemePolarity, spec_for};
use srx_icons::{FileTint, OpticalSize, resolve_file_icon};
use srx_kit::tv::{TV_OVERSCAN_PERCENT, TvFocusProfile, TvSanitizedView, canonical_wallboard_grid};
use srx_kit::{
    AirgapSurfaceView, CANONICAL_SURFACE_DEFAULTS, DiffHunkRisk, FidelityProfile,
    IdentityDetailView, IdentityStatusView, MeshBannerState, OpticalFrontierSurfaceView,
    ProximitySurfaceView, UiDensity, classify_hunk_risk, density_metrics,
    format_ambient_usage_badge, morph_badge_radius_px, morph_card_radius_px,
    morph_control_radius_px, morph_inner_radius_px, morph_pill_radius_px, pill_padding_metrics,
};
use srx_policy::PolicyDecision;
use srx_proto::{
    EgressTier, GateStatus, HostRadioAdvisory, OrchTaskStatus, SessionReadResp, WorktreeCardState,
    WorktreeDiffResp,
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
    ("loha", "Loha", ThemeId::LohaDark, ThemeId::LohaLight),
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
    (
        "mandrh",
        "Mandrh",
        ThemeId::MandrhDark,
        ThemeId::MandrhLight,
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
    pub browser_snapshot: Option<&'a srx_proto::BrowserSnapshotPayload>,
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
  --bg: #180C10; --panel: #211018; --elev: #311421; --term-bg: #100408; --border: rgba(100,116,139,0.30);
  --border-hi: rgba(220,130,10,0.45); --ink: #F8FAFC; --prose: #CBD5E1; --muted: #94A3B8;
  --accent: #DC820A; --accent-hi: #F59E0B; --cta-bg: #F8FAFC; --cta-ink: #180C10;
  --ok: #4ADE80; --ok-soft: rgba(74,222,128,0.12);
  --warn: #EAB308; --warn-soft: rgba(234,179,8,0.12);
  --bad: #F87171; --bad-soft: rgba(248,113,113,0.12);
  --info: #38BDF8; --info-soft: rgba(56,189,248,0.12);
  --shadow-card: 0 1px 0 rgba(255,255,255,0.04) inset, 0 12px 32px rgba(0,0,0,0.32);
  --r-xs: 6px; --r-inner: 7px; --r-sm: 8px; --r-ctrl: 10px; --r-md: 12px; --r-lg: 14px; --r-pill: 999px;
  --header-h: 56px;
  --font-sans: "SF Pro Display", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
  --font-mono: "Sharbh Mono Nerd Font", "Sharbh Symbols Nerd Font", ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
}
@media (max-width: 1023px) { :root { --header-h: 96px; } }
@media (max-width: 599px) { :root { --header-h: 128px; } }
@media (prefers-color-scheme: light) {
  :root:has(#fam-sharbh:checked):has(#mode-auto:checked) {
    color-scheme: light;
    --bg: #FFF3F7; --panel: #F7E7ED; --elev: #EFE0E6; --term-bg: #180C10; --border: rgba(0,0,0,0.09);
    --border-hi: rgba(140,75,0,0.45); --ink: #140B0E; --prose: #334155; --muted: #475569;
    --accent: #8C4B00; --accent-hi: #6E3B00; --cta-bg: #140B0E; --cta-ink: #FFF3F7;
    --ok: #166534; --ok-soft: rgba(22,101,52,0.10);
    --warn: #3B2F00; --warn-soft: rgba(59,47,0,0.10);
    --bad: #B91C1C; --bad-soft: rgba(185,28,28,0.09);
    --info: #0369A1; --info-soft: rgba(3,105,161,0.10);
    --shadow-card: 0 1px 0 rgba(255,255,255,0.9) inset, 0 8px 24px rgba(15,23,42,0.06);
  }
}
:root:has(#mode-night:checked) { color-scheme: dark; }
:root:has(#fam-sharbh:checked):has(#mode-day:checked) {
  color-scheme: light;
  --bg: #FFF3F7; --panel: #F7E7ED; --elev: #EFE0E6; --term-bg: #180C10; --border: rgba(0,0,0,0.09);
  --border-hi: rgba(140,75,0,0.45); --ink: #140B0E; --prose: #334155; --muted: #475569;
  --accent: #8C4B00; --accent-hi: #6E3B00; --cta-bg: #140B0E; --cta-ink: #FFF3F7;
  --ok: #166534; --ok-soft: rgba(22,101,52,0.10);
  --warn: #3B2F00; --warn-soft: rgba(59,47,0,0.10);
  --bad: #B91C1C; --bad-soft: rgba(185,28,28,0.09);
  --info: #0369A1; --info-soft: rgba(3,105,161,0.10);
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
  background: var(--panel); background: color-mix(in srgb, var(--panel) 88%, transparent);
  -webkit-backdrop-filter: blur(18px); backdrop-filter: blur(18px);
}
.header-inner, .wrap { max-width: 1440px; margin: 0 auto; padding: 0 20px; }
.header-inner { display: flex; align-items: center; justify-content: space-between; min-height: 52px; gap: 0.75rem; flex-wrap: wrap; }
.brand { display: inline-flex; align-items: center; gap: 0.55rem; font-weight: 800; letter-spacing: 0.08em; font-size: 0.86rem; color: var(--ink); text-decoration: none; }
.brand-mark { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; border-radius: var(--r-inner); background: var(--accent); color: var(--cta-ink); font-family: var(--font-mono); font-size: 0.7rem; font-weight: 900; letter-spacing: 0; }
.badge {
  display: inline-flex; align-items: center; gap: 0.32rem; padding: 0.16rem 0.52rem;
  border-radius: var(--r-xs); border: 1px solid var(--border); background: var(--elev);
  font-family: var(--font-mono); font-size: 0.7rem; font-weight: 700; color: var(--prose);
  box-shadow: none; white-space: nowrap;
}
.badge-ok { border-color: rgba(48,209,88,0.42); background: var(--ok-soft); color: var(--ok); }
.badge-warn { border-color: rgba(230,199,163,0.42); background: var(--warn-soft); color: var(--warn); }
.badge-bad { border-color: rgba(255,69,58,0.42); background: var(--bad-soft); color: var(--bad); }
.badge-info { border-color: rgba(56,189,248,0.42); background: var(--info-soft); color: var(--info); }
.mode-switch {
  display: inline-flex; align-items: center; gap: 3px; min-height: 30px; padding: 3px;
  border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev);
}
.mode-opt {
  display: inline-flex; align-items: center; justify-content: center; height: 24px; padding: 0 0.6rem;
  border-radius: var(--r-inner); font-size: 0.74rem; font-weight: 650; color: var(--muted); cursor: pointer;
  transition: background-color 140ms ease, color 140ms ease;
}
:root:has(#mode-day:checked) .mode-opt[for="mode-day"],
:root:has(#mode-auto:checked) .mode-opt[for="mode-auto"],
:root:has(#mode-night:checked) .mode-opt[for="mode-night"] { background: var(--accent); color: var(--cta-ink); }
.fam-bar { display: flex; flex-wrap: wrap; gap: 0.32rem; margin: 0.65rem 0 1rem; align-items: center; }
.fam-pill {
  display: inline-flex; align-items: center; gap: 0.32rem; padding: var(--sp-chip-py, 4px) var(--sp-chip-px, 10px);
  border-radius: var(--r-pill); border: 1px solid var(--border); background: var(--panel);
  color: var(--muted); font-size: 0.72rem; font-weight: 640; cursor: pointer;
  transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
}
.fam-pill:hover { border-color: var(--border-hi); color: var(--ink); }
.fam-dot { width: 9px; height: 9px; border-radius: 50%; flex-shrink: 0; border: 1px solid rgba(148,163,184,0.45); }
.wrap { padding: 1.15rem 20px 3.5rem; }
.hero { margin-bottom: 1rem; }
.catalog-bar { display: flex; flex-direction: column; gap: 0.65rem; padding: 0.65rem 0 0.85rem; margin: 0 0 0.9rem; border-bottom: 1px solid var(--border); }
.catalog-bar-top { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 0.45rem 1rem; }
.catalog-bar-title { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.3rem 0.75rem; min-width: 0; }
.catalog-bar h1 { margin: 0; font-size: clamp(1.3rem, 2.2vw, 1.65rem); line-height: 1.18; letter-spacing: -0.022em; color: var(--ink); display: inline-flex; align-items: center; gap: 0.45rem; }
.catalog-sub { margin: 0; font-size: 0.86rem; color: var(--muted); }
.catalog-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 0.36rem; }
.catalog-controls { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.55rem 0.85rem; }
.catalog-filter-form { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; margin: 0; }
.catalog-filter-form input[type="text"] { max-width: 220px; padding: 0.36rem 0.62rem; font-size: 0.8rem; }
.sha-cell { display: inline-block; max-width: 14ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; user-select: all; font-family: var(--font-mono); font-size: 0.78rem; }
.hero-pair { max-width: 960px; margin: 2.2rem auto 1.4rem; text-align: center; }
.hero-pair h1 { font-size: clamp(2rem, 4vw, 2.9rem); letter-spacing: -0.035em; margin: 0.6rem 0 0.55rem; line-height: 1.08; }
.hero-pair p { max-width: 620px; margin: 0 auto 0.85rem; }
.hero-pair .pills { justify-content: center; }
.pair-shell { max-width: 960px; margin: 0 auto; }
.ws-topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 0.85rem; flex-wrap: wrap;
  padding: 0.65rem 0.95rem; border-radius: var(--r-md); border: 1px solid var(--border);
  background: var(--panel); box-shadow: var(--shadow-card); margin-bottom: 0.75rem;
}
.ws-topbar-left { display: flex; flex-direction: column; gap: 0.35rem; min-width: 0; }
.ws-topbar h1 { font-size: 1.12rem; letter-spacing: -0.02em; margin: 0; line-height: 1.2; }
.ws-topbar-actions { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.ws-topbar-actions form { margin: 0; }
.skip-link {
  position: absolute; left: -9999px; top: 0.5rem; z-index: 90;
  padding: 0.45rem 0.9rem; border-radius: var(--r-ctrl);
  background: var(--cta-bg); color: var(--cta-ink); border: 2px solid var(--accent);
  font-size: 0.8rem; font-weight: 700; text-decoration: none;
}
.skip-link:focus-visible { left: 0.75rem; outline: none; }
.ws-kbd-drawer { position: relative; }
.ws-kbd-drawer summary { list-style: none; }
.ws-kbd-drawer summary::-webkit-details-marker { display: none; }
.ws-kbd-pop {
  position: absolute; right: 0; top: calc(100% + 0.4rem); z-index: 60;
  min-width: 240px; padding: 0.75rem 0.9rem; border-radius: var(--r-md);
  border: 1px solid var(--border-hi); background: var(--panel); box-shadow: var(--shadow-card);
}
.ws-tools-pop {
  display: flex; flex-direction: column; gap: 0.35rem; min-width: 210px;
}
.ws-tools-pop .btn { width: 100%; justify-content: flex-start; text-align: left; }
h1 { font-size: clamp(1.65rem, 3.2vw, 2.25rem); letter-spacing: -0.03em; margin: 0.35rem 0 0.45rem; line-height: 1.12; }
h2 { font-size: 1.02rem; margin: 0 0 0.5rem; letter-spacing: -0.015em; display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }
h3 { font-size: 0.88rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 0 0 0.45rem; display: flex; align-items: center; gap: 0.38rem; flex-wrap: wrap; }
h4 { font-size: 0.84rem; margin: 0 0 0.4rem; display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; }
p { margin: 0 0 0.65rem; color: var(--prose); font-size: 0.9rem; }
.grid { display: grid; gap: var(--sp-item-gap, 8px); grid-template-columns: 1fr; }
@media (min-width: 860px) { .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.ws-grid { display: grid; gap: var(--sp-section-gap, 16px); grid-template-columns: minmax(0, 1fr); margin-bottom: var(--sp-section-gap, 16px); align-items: start; }
@media (min-width: 960px) { .ws-grid { grid-template-columns: 280px minmax(0, 1fr); } }
.ws-main-col { display: flex; flex-direction: column; gap: var(--sp-section-gap, 16px); min-width: 0; }
.card {
  container-type: inline-size;
  background: var(--panel); border: 1px solid var(--border); border-radius: var(--r-md); padding: var(--sp-card-pad, 12px);
  box-shadow: var(--shadow-card);
}
.card-hi { border-color: var(--border-hi); }
.card-spacer { margin-top: var(--sp-section-gap, 16px); }
.term-deck {
  background: var(--term-bg); border: 1px solid var(--border-hi); border-radius: var(--r-md);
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
  margin: 0; padding: 0.85rem 1rem; border-radius: var(--r-ctrl); border: 1px solid rgba(255,255,255,0.08);
  background: #050609; color: #E5E7EB; font-family: var(--font-mono); font-size: 0.8rem;
  line-height: 1.55; max-height: 360px; overflow: auto; white-space: pre-wrap; word-break: break-word;
}
.term-prompt-row {
  display: flex; align-items: center; gap: 0.5rem; padding: 0.45rem 0.7rem;
  border-radius: var(--r-ctrl); border: 1px solid rgba(212,173,132,0.34); background: #050609;
}
.term-prompt-sig { color: var(--accent); font-family: var(--font-mono); font-weight: 800; font-size: 0.85rem; }
.term-prompt-row input[type="text"] {
  border: 0; background: transparent; padding: 0.25rem 0.2rem; color: #F8FAFC; font-size: 0.82rem; flex: 1;
}
.term-prompt-row input[type="text"]:focus { outline: 2px solid var(--border-hi); outline-offset: -2px; }
.term-sessions { display: flex; flex-wrap: wrap; gap: 0.45rem; }
.term-sess-pill {
  display: inline-flex; align-items: center; gap: 0.45rem; padding: var(--sp-chip-py, 4px) var(--sp-chip-px, 10px);
  border-radius: var(--r-pill); border: 1px solid var(--border); background: rgba(255,255,255,0.03);
  font-family: var(--font-mono); font-size: 0.74rem; color: var(--prose);
}
.term-sess-pill .btn { padding: 0.22rem 0.56rem; font-size: 0.72rem; }
.term-empty {
  padding: 1.35rem 1rem; border-radius: var(--r-ctrl); border: 1px dashed rgba(255,255,255,0.14);
  background: rgba(255,255,255,0.02); color: #94A3B8; font-family: var(--font-mono); font-size: 0.8rem;
  text-align: center;
}
.pills { display: flex; flex-wrap: wrap; gap: 0.38rem; margin: 0.4rem 0; align-items: center; }
label.field-lbl { display: block; font-size: 0.74rem; font-weight: 700; color: var(--ink); margin: 0.65rem 0 0.25rem; }
input[type="text"], select, textarea {
  width: 100%; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--bg);
  color: var(--ink); padding: 0.52rem 0.7rem; font-family: var(--font-mono); font-size: 0.82rem;
  transition: border-color 140ms ease;
}
input[type="text"]:focus, select:focus, textarea:focus { outline: none; border-color: var(--border-hi); }
textarea { min-height: 112px; resize: vertical; }
.row { display: grid; gap: 0.65rem; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.check-row { display: flex; flex-wrap: wrap; gap: 1rem; margin: 0.7rem 0; font-size: 0.82rem; color: var(--prose); }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 0.36rem;
  min-height: 34px; padding: var(--sp-btn-py, 6px) var(--sp-btn-px, 14px); border-radius: var(--r-ctrl); border: 1px solid var(--border);
  background: var(--elev); color: var(--ink); font-weight: 600; font-size: 0.84rem; line-height: 1.25; cursor: pointer;
  text-decoration: none; font-family: var(--font-sans); white-space: nowrap;
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.08), 0 1px 2px rgba(0,0,0,0.08);
  transition: border-color 140ms ease, background-color 140ms ease, transform 120ms ease;
}
.btn:hover { border-color: var(--border-hi); transform: translateY(-1px); }
.btn-primary {
  background: var(--accent); color: var(--cta-ink);
  border-color: color-mix(in srgb, var(--accent-hi) 42%, transparent); font-weight: 680;
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.22), 0 4px 12px -4px color-mix(in srgb, var(--accent) 40%, transparent);
}
.btn-primary:hover { background: var(--accent-hi); }
.btn-danger { border-color: rgba(255,69,58,0.45); background: var(--bad-soft); color: var(--bad); }
.btn-row { display: flex; flex-wrap: wrap; gap: var(--sp-item-gap, 8px); margin-top: var(--sp-item-gap, 8px); align-items: center; }
.pair-meta { margin-top: 1rem; }
.pair-meta summary { cursor: pointer; font-size: 0.8rem; font-weight: 660; color: var(--muted); }
.pair-meta .kv { margin-top: 0.65rem; }
.file-list { display: flex; flex-direction: column; gap: 0.14rem; max-height: 520px; overflow-y: auto; margin-top: 0.55rem; }
.file-form { margin: 0; }
.file-row {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  padding: 0.34rem 0.58rem; border-radius: var(--r-inner); border: 0; border-left: 2px solid transparent;
  background: transparent; color: var(--prose); font-family: var(--font-mono); font-size: 0.78rem;
  cursor: pointer; text-align: left;
  transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
}
.file-row:hover { background: var(--elev); border-left-color: var(--accent); color: var(--ink); }
.file-row--dir { color: var(--accent-hi); font-weight: 700; }
.file-size { color: var(--muted); font-size: 0.7rem; flex-shrink: 0; }
.code-view {
  background: var(--bg); border: 1px solid var(--border); border-radius: var(--r-ctrl);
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
.approval-capsule-active { border: 1px solid var(--bad); border-radius: var(--r-ctrl); padding: 0.65rem 0.75rem; box-shadow: inset 3px 0 0 var(--bad); background: var(--bad-soft); }
.cvd-pill {
  display: inline-flex; align-items: center; gap: 0.36rem; padding: 0.28rem 0.72rem;
  border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev);
  color: var(--prose); font-size: 0.76rem; font-weight: 700; cursor: pointer; margin-left: auto;
}
:root:has(#cvd-safe:checked) .cvd-pill { border-color: var(--info); background: var(--info-soft); color: var(--info); }
.search-form { display: flex; gap: 0.4rem; margin: 0.5rem 0 0.65rem; }
.search-form input[type="text"] { padding: 0.38rem 0.6rem; font-size: 0.78rem; }
.search-form .btn { padding: 0.36rem 0.78rem; font-size: 0.78rem; }
.hit-list { display: flex; flex-direction: column; gap: 0.26rem; max-height: 220px; overflow-y: auto; margin-bottom: 0.7rem; padding-bottom: 0.55rem; border-bottom: 1px solid var(--border); }
.hit-row {
  width: 100%; display: flex; flex-direction: column; gap: 0.12rem; padding: 0.36rem 0.55rem;
  border-radius: var(--r-sm); border: 1px solid var(--border); background: var(--bg);
  color: var(--ink); font-family: var(--font-mono); font-size: 0.74rem; cursor: pointer; text-align: left;
}
.hit-row:hover { border-color: var(--border-hi); background: var(--elev); }
.hit-loc { color: var(--accent-hi); font-weight: 700; }
.hit-txt { color: var(--prose); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; width: 100%; }
.plan-list { display: grid; gap: 0.34rem; grid-template-columns: 1fr; max-height: 360px; overflow-y: auto; margin-top: 0.65rem; }
@media (min-width: 860px) { .plan-list { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.plan-row {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  padding: 0.48rem 0.72rem; border-radius: var(--r-ctrl); border: 1px solid var(--border);
  background: var(--bg); color: var(--ink); font-size: 0.8rem; cursor: pointer; text-align: left;
}
.plan-row:hover { border-color: var(--border-hi); background: var(--elev); }
.plan-meta { display: flex; flex-direction: column; min-width: 0; gap: 0.1rem; }
.plan-key { font-family: var(--font-mono); font-size: 0.72rem; color: var(--accent-hi); font-weight: 700; }
.plan-title { color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chat-text { color: var(--ink); white-space: pre-wrap; overflow-wrap: anywhere; }
.status-done { border-color: var(--ok); background: var(--ok-soft); color: var(--ok); }
.status-todo { border-color: var(--info); background: var(--info-soft); color: var(--info); }
.status-backlog { border-color: var(--warn); background: var(--warn-soft); color: var(--warn); }
.plan-dag-wrap { margin-top: 0.65rem; padding: 0.7rem; border-radius: var(--r-md); border: 1px solid var(--border); background: var(--bg); overflow-x: auto; }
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
.plan-mermaid { margin: 0.45rem 0 0; padding: 0.55rem 0.7rem; border-radius: var(--r-sm); border: 1px solid var(--border); background: var(--panel); color: var(--ink); font-family: var(--font-mono); font-size: 0.74rem; overflow-x: auto; }
.plan-edit-box { margin-top: 0.65rem; padding: 0.6rem 0.75rem; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--bg); }
.plan-edit-box summary { cursor: pointer; font-size: 0.78rem; font-weight: 660; color: var(--accent-hi); }
.plan-edit-grid { display: grid; gap: 0.65rem; margin-top: 0.65rem; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
.plan-edit-form { display: flex; flex-direction: column; gap: 0.35rem; padding: 0.55rem; border-radius: var(--r-sm); border: 1px solid var(--border); background: var(--panel); }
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
.plan-tabs {
  display: inline-flex; flex-wrap: wrap; align-items: center; gap: 3px; padding: 3px; margin: 0.55rem 0 0.15rem;
  border-radius: var(--r-ctrl); border: 1px solid var(--border);
  background: color-mix(in srgb, var(--ink) 7%, var(--panel));
  box-shadow: inset 0 1px 2px rgba(0,0,0,0.08);
}
.plan-tab {
  display: inline-flex; align-items: center; padding: 0.22rem 0.68rem; border-radius: var(--r-inner);
  border: 1px solid transparent; background: transparent; color: var(--prose);
  font-size: 0.74rem; font-weight: 660; cursor: pointer;
}
:root:has(#plan-all:checked) .plan-tab[for="plan-all"],
:root:has(#plan-done:checked) .plan-tab[for="plan-done"],
:root:has(#plan-todo:checked) .plan-tab[for="plan-todo"],
:root:has(#plan-backlog:checked) .plan-tab[for="plan-backlog"] {
  background: var(--accent); color: var(--cta-ink); border-color: transparent;
}
:root:has(#plan-done:checked) .plan-item:not(.plan-item--done),
:root:has(#plan-todo:checked) .plan-item:not(.plan-item--todo),
:root:has(#plan-backlog:checked) .plan-item:not(.plan-item--backlog) { display: none; }
.search-wrap { display: flex; flex-direction: column; gap: 0.36rem; margin: 0.5rem 0 0.65rem; }
.search-wrap .search-form { margin: 0; }
.scope-chk { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.74rem; color: var(--muted); cursor: pointer; }
.audit-list { display: flex; flex-direction: column; gap: 0.28rem; max-height: 260px; overflow-y: auto; margin-top: 0.55rem; }
.audit-row {
  display: grid; grid-template-columns: minmax(96px, 124px) minmax(88px, auto) minmax(0, 1fr) auto; gap: 0.55rem; align-items: center;
  padding: 0.36rem 0.6rem; border-radius: var(--r-sm); border: 1px solid var(--border); background: var(--bg);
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
.btn, .fam-pill, .plan-tab, .mode-opt, .cvd-pill, .density-pill, .morph-opt, .ws-tab, a.badge { min-height: 24px; min-width: 24px; }
@media (pointer: coarse) {
  .btn, .fam-pill, .plan-tab, .mode-opt, .cvd-pill, .density-pill, .morph-opt, .ws-tab, .file-row, .plan-row, a.badge { min-height: 44px; min-width: 44px; }
}
@container (max-width: 520px) {
  .audit-row { grid-template-columns: minmax(0, 1fr); gap: 0.25rem; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; }
  .btn:hover { transform: none; }
}
.diff-section { margin-top: 0.65rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); overflow: hidden; background: var(--panel); }
.diff-section--high { border-color: var(--bad); }
.diff-section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.45rem 0.75rem; background: var(--elev); border-bottom: 1px solid var(--border); font-size: 0.82rem; }
.diff-fold { margin-top: 0.65rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--panel); overflow: hidden; }
.diff-fold > summary { cursor: pointer; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.45rem 0.75rem; background: var(--elev); font-size: 0.82rem; color: var(--muted); list-style: none; }
.diff-fold > summary::-webkit-details-marker { display: none; }
.tv-header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; min-width: 0; }
.tv-title { font-size: clamp(2rem, 4.4vw, 3.4rem); letter-spacing: -0.03em; margin: 0; line-height: 1.08; }
.tv-kpis { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
.tv-kpi { background: var(--panel); border: 1px solid var(--border); border-radius: var(--r-lg); padding: 1.25rem 1.4rem; min-width: 0; }
.tv-stat { font-size: clamp(2rem, 3.8vw, 3rem); font-weight: 800; font-variant-numeric: tabular-nums; line-height: 1.1; color: var(--ink); }
.tv-label { font-size: 0.86rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; margin-top: 0.35rem; }
.tv-grid { display: grid; gap: 1.1rem; grid-template-columns: repeat(2, minmax(0, 1fr)); }
@media (max-width: 767px) { .tv-grid { grid-template-columns: minmax(0, 1fr); } }
.tv-card { background: var(--panel); border: 1px solid var(--border); border-radius: var(--r-lg); padding: 1.25rem 1.4rem; min-width: 0; }
.tv-card.tv-focused { outline: 3px solid var(--accent-hi); outline-offset: 2px; border-color: var(--accent-hi); }
.tv-dpad-nav { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
.tv-card-row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.55rem 0; border-bottom: 1px solid var(--border); font-size: 1.05rem; min-width: 0; }
.tv-card-row > span:first-child { min-width: 0; overflow-wrap: anywhere; }
.tv-card-row:last-child { border-bottom: 0; }
.tv-key { font-family: var(--font-mono); font-size: 0.9rem; color: var(--accent-hi); font-weight: 700; }
.alert {
  padding: 0.82rem 1rem; border-radius: var(--r-md); border: 1px solid var(--border);
  background: var(--info-soft); color: var(--ink); margin-bottom: 1rem; font-size: 0.9rem;
}
.alert-ok { border-color: var(--ok); background: var(--ok-soft); }
.alert-bad { border-color: var(--bad); background: var(--bad-soft); }
.alert-warn { border-color: var(--warn); background: var(--warn-soft); }
.invite-box {
  padding: 0.78rem 0.95rem; border-radius: var(--r-md); border: 1px solid var(--warn);
  background: var(--warn-soft); font-family: var(--font-mono); font-size: 0.82rem;
  margin-top: 0.75rem; word-break: break-all;
}
.kv { display: grid; grid-template-columns: minmax(150px, max-content) minmax(0, 1fr); gap: 0.36rem 1rem; font-size: 0.83rem; }
.kv dt { color: var(--muted); font-family: var(--font-mono); }
.kv dd { margin: 0; color: var(--ink); font-family: var(--font-mono); word-break: break-all; }
.nav-primary { display: inline-flex; align-items: center; gap: 0.2rem; flex-wrap: wrap; }
.nav-primary a { padding: 0.28rem 0.62rem; border-radius: var(--r-sm); text-decoration: none; color: var(--prose); font-size: 0.8rem; font-weight: 560; white-space: nowrap; transition: background-color 140ms ease, color 140ms ease; }
.nav-primary a:hover { background: var(--elev); color: var(--ink); }
.nav-primary form { display: inline-flex; margin: 0; }
.nav-primary .nav-btn { padding: 0.28rem 0.62rem; border: 0; border-radius: var(--r-sm); background: transparent; color: var(--prose); font-family: inherit; font-size: 0.8rem; font-weight: 560; line-height: inherit; white-space: nowrap; cursor: pointer; transition: background-color 140ms ease, color 140ms ease; }
.nav-primary .nav-btn:hover { background: var(--elev); color: var(--ink); }
.vp-frame { margin: 0.9rem 0 0; border: 1px solid var(--border); border-radius: var(--r-ctrl); overflow: hidden; background: var(--term-bg); }
.vp-frame img { display: block; width: 100%; height: auto; }
.vp-frame figcaption { padding: 0.48rem 0.78rem; border-top: 1px solid var(--border); font-family: var(--font-mono); font-size: 0.74rem; color: var(--muted); background: var(--elev); }
.vp-meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin: 0.35rem 0 0.85rem; }
.vp-controls { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.75rem; margin-top: 0.75rem; }
.vp-ctrl-form { display: flex; flex-direction: column; gap: 0.45rem; padding: 0.85rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--bg); }
.vp-ctrl-form h3 { margin: 0; font-size: 0.82rem; font-weight: 680; color: var(--ink); }
.vp-ctrl-form--wide { grid-column: 1 / -1; }
.vp-input-row { display: grid; grid-template-columns: minmax(140px, 1fr) minmax(120px, 140px) minmax(180px, 2fr) auto; gap: 0.5rem; align-items: end; }
@media (max-width: 767px) { .vp-input-row { grid-template-columns: minmax(0, 1fr); } }
.srx-table-wrap { overflow-x: auto; }
.srx-table { width: 100%; border-collapse: collapse; margin-top: 0.65rem; font-size: 0.82rem; font-family: var(--font-mono); }
.srx-table th, .srx-table td { text-align: left; padding: 0.48rem 0.65rem; border-bottom: 1px solid var(--border); }
.srx-table th { color: var(--muted); font-weight: 650; }
.srx-table tr:last-child th, .srx-table tr:last-child td { border-bottom: 0; }
.code-pre { margin: 0.65rem 0; padding: 0.75rem 0.9rem; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--term-bg); color: var(--ink); font-family: var(--font-mono); font-size: 0.78rem; overflow: auto; max-height: 320px; }
.vp-inline-form { display: inline-flex; margin: 0; }
.srx-prose section { background: var(--panel); border: 1px solid var(--border); border-radius: var(--r-md); padding: var(--sp-card-pad, 14px); margin-top: var(--sp-section-gap, 16px); box-shadow: var(--shadow-card); }
.srx-prose h1 { margin: 0 0 0.55rem; font-size: 1.45rem; }
.srx-prose h2 { margin: 0 0 0.55rem; font-size: 1.05rem; }
.srx-prose a { color: var(--accent-hi); }
.srx-prose code { font-family: var(--font-mono); font-size: 0.82em; padding: 0.1rem 0.34rem; border-radius: var(--r-xs); background: var(--elev); color: var(--ink); }
.srx-prose pre { margin: 0.65rem 0; padding: 0.75rem 0.9rem; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--term-bg); color: var(--ink); font-family: var(--font-mono); font-size: 0.8rem; overflow: auto; }
.srx-prose table { width: 100%; border-collapse: collapse; margin: 0.65rem 0; font-size: 0.82rem; font-family: var(--font-mono); }
.srx-prose th, .srx-prose td { text-align: left; padding: 0.45rem 0.6rem; border-bottom: 1px solid var(--border); }
.srx-prose th { color: var(--muted); font-weight: 650; }
.srx-prose form { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin: 0.55rem 0; }
.srx-prose label { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.82rem; color: var(--prose); }
.srx-prose input:not([type="checkbox"]):not([type="radio"]):not([type="hidden"]), .srx-prose select, .srx-prose textarea { width: auto; min-width: 140px; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--bg); color: var(--ink); padding: 0.42rem 0.65rem; font-family: var(--font-mono); font-size: 0.82rem; }
.srx-prose button { display: inline-flex; align-items: center; justify-content: center; min-height: 32px; padding: 0.36rem 0.82rem; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev); color: var(--ink); font-family: var(--font-sans); font-size: 0.82rem; font-weight: 600; cursor: pointer; }
.srx-prose button:hover { border-color: var(--border-hi); }
.srx-prose details { margin: 0.45rem 0; padding: 0.6rem 0.85rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--panel); }
.srx-prose summary { cursor: pointer; font-weight: 650; color: var(--ink); }
.srx-prose ul, .srx-prose ol { padding-left: 1.35rem; margin: 0.45rem 0; }
.srx-prose li { margin: 0.3rem 0; }
.srx-prose svg { max-width: 100%; height: auto; color: var(--accent-hi); }
.cvd-toggle { display: inline-flex; align-items: center; gap: 0.25rem; height: 30px; padding: 0 0.56rem; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev); color: var(--muted); font-size: 0.72rem; font-weight: 650; cursor: pointer; white-space: nowrap; }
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
.roam-shell { max-width: 1440px; margin: 0 auto; padding: 1rem 20px 2rem; display: grid; grid-template-columns: minmax(240px, 280px) minmax(0, 1fr); gap: 1rem; align-items: start; }
@media (max-width: 860px) { .roam-shell { grid-template-columns: minmax(0, 1fr); } }
.roam-sidebar { display: flex; flex-direction: column; gap: 0.85rem; padding: 0.85rem; border: 1px solid var(--border); border-radius: var(--r-card); background: var(--panel); min-width: 0; }
.roam-sidebar h2 { margin: 0 0 0.45rem; font-size: 0.76rem; font-family: var(--font-mono); text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
.roam-main { display: flex; flex-direction: column; gap: 1rem; min-width: 0; }
.roam-appbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.65rem; padding: 0.75rem 0.95rem; border: 1px solid var(--border); border-radius: var(--r-card); background: var(--panel); }
.roam-tabs { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 0.35rem; }
.roam-tab { display: inline-flex; align-items: center; gap: 0.3rem; padding: 0.3rem 0.7rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--elev); color: var(--prose); font-family: inherit; font-size: 0.8rem; font-weight: 560; text-decoration: none; cursor: pointer; white-space: nowrap; }
.roam-tab:hover { border-color: var(--border-hi); color: var(--ink); }
.roam-tab-active { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 16%, var(--elev)); color: var(--ink); font-weight: 650; }
.roam-tree { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.25rem; }
.roam-tree-item { display: flex; align-items: center; justify-content: space-between; gap: 0.4rem; padding: 0.32rem 0.55rem; border: 1px solid transparent; border-radius: var(--r-sm); color: var(--prose); font-size: 0.82rem; text-decoration: none; overflow-wrap: anywhere; }
.roam-tree-item:hover { background: var(--elev); color: var(--ink); }
.roam-tree-active { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 14%, var(--elev)); color: var(--ink); font-weight: 620; }
.roam-card { border: 1px solid var(--border); border-radius: var(--r-card); background: var(--panel); padding: 1rem; min-width: 0; }
.roam-card h1, .roam-card h2 { margin-top: 0; }
.roam-cards { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem; }
@media (max-width: 640px) { .roam-cards { grid-template-columns: minmax(0, 1fr); } }
.roam-chat-log { display: flex; flex-direction: column; gap: 0.65rem; margin: 0.75rem 0; }
.roam-msg { border: 1px solid var(--border); border-radius: var(--r-card); padding: 0.65rem 0.85rem; background: var(--elev); }
.roam-msg-user { border-left: 3px solid var(--accent); }
.roam-msg-assistant { border-left: 3px solid var(--border-hi); background: var(--bg); }
.roam-msg-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; font-family: var(--font-mono); font-size: 0.72rem; color: var(--muted); margin-bottom: 0.35rem; }
.roam-msg-body { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font-size: 0.88rem; line-height: 1.5; }
.roam-composer { display: flex; flex-direction: column; gap: 0.55rem; margin-top: 0.75rem; }
.roam-composer textarea { width: 100%; box-sizing: border-box; padding: 0.55rem 0.7rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--bg); color: var(--ink); font-family: inherit; font-size: 0.88rem; resize: vertical; }
.roam-composer-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.55rem; }
.roam-mode-group { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 0.3rem; }
.roam-inline-form { display: inline-flex; margin: 0; gap: 0.3rem; align-items: center; }
.roam-inline-form input { min-width: 0; flex: 1 1 auto; }
.roam-badge { display: inline-flex; align-items: center; padding: 0.12rem 0.45rem; border: 1px solid var(--border); border-radius: var(--r-sm); font-family: var(--font-mono); font-size: 0.68rem; color: var(--muted); background: var(--bg); white-space: nowrap; }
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

/// Emits CSS custom properties for any unified [`srx_icons::community::ThemeRef`].
fn emit_palette_vars(
    out: &mut String,
    selector: &str,
    theme_ref: srx_icons::community::ThemeRef,
    cvd: bool,
) {
    let palette = srx_icons::community::palette_for(theme_ref, cvd);
    let chrome = palette.chrome();
    let syn = palette.syntax();
    let diff = palette.diff();
    let is_light = !palette.is_dark();
    let is_hc = palette.is_high_contrast;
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
    let shadow_override =
        if theme_ref == srx_icons::community::ThemeRef::Builtin(ThemeId::ShunyaDark) || is_hc {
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

/// Parses and validates `/assets/theme/<slug>/<polarity>/<cvd>.css` against the compiled allowlist.
///
/// Rejects path traversal, unknown slugs, mismatched polarity, or extra segments (`None` -> 404).
#[must_use]
pub fn parse_theme_css_route(path: &str) -> Option<(srx_icons::community::ThemeRef, bool)> {
    let inner = path.strip_prefix("/assets/theme/")?.strip_suffix(".css")?;
    let mut parts = inner.split('/');
    let slug = parts.next()?;
    let polarity = parts.next()?;
    let cvd_seg = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    let want_dark = match polarity {
        "dark" => true,
        "light" => false,
        _ => return None,
    };
    let cvd = match cvd_seg {
        "std" => false,
        "cvd" => true,
        _ => return None,
    };
    let theme_ref = if let Some(family) = ThemeFamily::from_slug(slug) {
        srx_icons::community::ThemeRef::Builtin(if want_dark {
            family.dark_theme()
        } else {
            family.light_theme()
        })
    } else if slug == "hc" {
        srx_icons::community::ThemeRef::Builtin(if want_dark {
            ThemeId::HcDark
        } else {
            ThemeId::HcLight
        })
    } else if let Some(exact) = ThemeId::from_slug(slug) {
        if exact.is_dark() != want_dark {
            return None;
        }
        srx_icons::community::ThemeRef::Builtin(exact)
    } else {
        let exact = srx_icons::community::CommunityThemeId::from_slug(slug).or_else(|| {
            srx_icons::community::CommunityThemeId::from_family_slug(slug, want_dark)
        })?;
        if exact.is_dark() != want_dark {
            return None;
        }
        srx_icons::community::ThemeRef::Community(exact)
    };
    Some((theme_ref, cvd))
}

/// Returns the canonical sessionless stylesheet href for `(theme_slug, cvd_safe)`.
#[must_use]
pub fn theme_css_href(theme_slug: &str, cvd_safe: bool) -> String {
    let (theme_ref, _) = validate_theme_slug(theme_slug).unwrap_or((
        srx_icons::community::ThemeRef::Builtin(ThemeId::SharbhDark),
        "sharbh-dark",
    ));
    let family = theme_ref_family_slug(theme_ref);
    let polarity = match theme_ref.polarity() {
        ThemePolarity::Dark => "dark",
        ThemePolarity::Light => "light",
    };
    let cvd = if cvd_safe { "cvd" } else { "std" };
    format!("/assets/theme/{family}/{polarity}/{cvd}.css")
}

/// Builds a standalone sessionless stylesheet for one compiled `(ThemeRef, cvd_safe)` state.
///
/// Emits strictly pre-compiled `srx-icons::community::palette_for` values with zero user interpolation.
#[must_use]
pub fn build_theme_css(theme_ref: srx_icons::community::ThemeRef, cvd: bool) -> String {
    let polarity = match theme_ref.polarity() {
        ThemePolarity::Dark => "dark",
        ThemePolarity::Light => "light",
    };
    let cvd_label = if cvd { "cvd" } else { "std" };
    let mut out = format!(
        "/* Sharbh Theme: {} polarity={polarity} cvd={cvd_label} */\n",
        theme_ref.slug()
    );
    emit_palette_vars(&mut out, ":root", theme_ref, cvd);
    if cvd {
        out.push_str(".card, .morph-pop, .ws-pop { border-color: var(--border-hi); }\n");
    }
    if theme_ref == srx_icons::community::ThemeRef::Builtin(ThemeId::ShunyaDark)
        || theme_ref.is_high_contrast()
    {
        out.push_str("body { background: var(--bg); }\n");
    }
    out
}

fn emit_density_vars(out: &mut String, selector: &str, density: UiDensity) {
    let m = density_metrics(density);
    let p = pill_padding_metrics(density);
    out.push_str(&format!(
        "{selector} {{ --sp-card-pad: {}px; --sp-section-gap: {}px; --sp-item-gap: {}px; --sp-row-px: {}px; --sp-row-py: {}px; --sp-tab-h: {}px; --sp-row-h: {}px; --sp-capsule-pad: {}px; --sp-capsule-gap: {}px; --sp-badge-px: {}px; --sp-badge-py: {}px; --sp-chip-px: {}px; --sp-chip-py: {}px; --sp-btn-px: {}px; --sp-btn-py: {}px; --sp-btn-gap: {}px; --sp-tab-gap: {}px; }}\n",
        m.card_pad_px,
        m.section_gap_px,
        m.item_gap_px,
        m.row_px,
        m.row_py,
        m.tab_h_px,
        m.row_h_px,
        m.capsule_pad_px,
        m.capsule_gap_px,
        p.badge_px,
        p.badge_py,
        p.chip_px,
        p.chip_py,
        p.btn_px,
        p.btn_py,
        p.btn_gap_px,
        p.tab_gap_px,
    ));
}

fn emit_morph_radius_vars(out: &mut String, selector: &str, profile: FidelityProfile) {
    let badge = morph_badge_radius_px(profile);
    let inner = morph_inner_radius_px(profile);
    let ctrl = morph_control_radius_px(profile);
    let card = morph_card_radius_px(profile);
    let pill = morph_pill_radius_px(profile);
    out.push_str(&format!(
        "{selector} {{ --r-xs: {badge}px; --r-inner: {inner}px; --r-ctrl: {ctrl}px; --r-md: {card}px; --r-lg: {card}px; }}\n{selector} {{ --r-pill: {pill}px; }}\n"
    ));
}

/// Builds `/assets/app.css` dynamically from `srx_icons::theme::spec_for` and `srx_kit::density_metrics`.
pub fn build_app_css() -> String {
    let mut out = String::from(BASE_APP_CSS);
    out.push_str("/* --- Default Sharbh syntax tokens from srx-icons --- */\n");
    emit_syntax_vars(&mut out, ":root", ThemeId::SharbhDark, false);
    emit_syntax_vars(
        &mut out,
        ":root:has(#fam-sharbh:checked):has(#mode-day:checked)",
        ThemeId::SharbhLight,
        false,
    );
    out.push_str("@media (prefers-color-scheme: light) {\n");
    emit_syntax_vars(
        &mut out,
        "  :root:has(#fam-sharbh:checked):has(#mode-auto:checked)",
        ThemeId::SharbhLight,
        false,
    );
    out.push_str("}\n");

    out.push_str("/* --- 11-Family Trinity dots & live radio states from srx-icons --- */\n");
    let mut auto_light = String::new();
    for &(slug, _, dark_id, light_id) in TRINITY_FAMILIES {
        let dc = spec_for(dark_id, false).chrome();
        out.push_str(&format!(
            ".fam-dot--{slug} {{ background: linear-gradient(135deg, {} 50%, {} 50%); }}\n",
            hex(dc.bg_canvas),
            hex(dc.accent_primary)
        ));
        if slug != "sharbh" {
            let dark_sel = format!(":root:has(#fam-{slug}:checked)");
            emit_family_vars(&mut out, &dark_sel, dark_id, false);
            let day_sel = format!(":root:has(#fam-{slug}:checked):has(#mode-day:checked)");
            emit_family_vars(&mut out, &day_sel, light_id, false);
            let auto_sel = format!("  :root:has(#fam-{slug}:checked):has(#mode-auto:checked)");
            emit_family_vars(&mut auto_light, &auto_sel, light_id, false);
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
        out.push_str(&format!(
            ":root:has(#fam-{slug}:focus-visible) .fam-pill[for=\"fam-{slug}\"] {{ outline: 2px solid var(--border-hi); outline-offset: 2px; }}\n"
        ));
    }
    out.push_str(":root:has(#fam-shunya:checked):not(:has(#mode-day:checked)) body { background: var(--bg); }\n");

    out.push_str(
        "/* --- Density Phase 2 metrics from srx_kit::density_metrics (4 px grid) --- */\n",
    );
    emit_density_vars(&mut out, ":root", UiDensity::Normal);
    emit_density_vars(
        &mut out,
        ":root:has(#density-compact:checked)",
        UiDensity::Compact,
    );
    emit_density_vars(
        &mut out,
        ":root:has(#density-normal:checked)",
        UiDensity::Normal,
    );
    emit_density_vars(
        &mut out,
        ":root:has(#density-comfortable:checked)",
        UiDensity::Comfortable,
    );
    out.push_str("/* --- Concentric fidelity radii from srx_kit --- */\n");
    for (sel, profile) in [
        (":root:has(#morph-f0:checked)", FidelityProfile::Plain),
        (":root:has(#morph-f1:checked)", FidelityProfile::Solid),
        (":root:has(#morph-f2:checked)", FidelityProfile::Flat),
        (":root:has(#morph-f3:checked)", FidelityProfile::Balanced),
        (":root:has(#morph-f4:checked)", FidelityProfile::Layered),
        (":root:has(#morph-f5:checked)", FidelityProfile::Optical),
    ] {
        emit_morph_radius_vars(&mut out, sel, profile);
    }
    let tv_c = density_metrics(UiDensity::Comfortable);
    out.push_str(&format!(
        ".tv-shell {{ --sp-card-pad: {}px; --sp-section-gap: {}px; --sp-item-gap: {}px; --sp-row-px: {}px; --sp-row-py: {}px; --sp-tab-h: 64px; --sp-row-h: 64px; --sp-capsule-pad: {}px; --sp-capsule-gap: {}px; }}\n\
.tv-shell .btn, .tv-shell .tv-card-row {{ min-height: 64px; }}\n",
        tv_c.card_pad_px,
        tv_c.section_gap_px,
        tv_c.item_gap_px,
        tv_c.row_px,
        tv_c.row_py,
        tv_c.capsule_pad_px,
        tv_c.capsule_gap_px,
    ));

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
/* --- Pure-CSS 7-View Workspace Switcher, Minimal Thread Shell, Density & DX Styles --- */\n\
.ws-nav { display: flex; flex-wrap: wrap; gap: 3px; align-items: center; margin: var(--sp-section-gap) 0; padding: 3px; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: color-mix(in srgb, var(--ink) 7%, var(--panel)); box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.08); position: sticky; top: var(--header-h); z-index: 30; }\n\
.ws-tab { display: inline-flex; align-items: center; gap: 0.36rem; min-height: var(--sp-tab-h); padding: var(--sp-row-py) var(--sp-row-px); border-radius: var(--r-inner); border: 1px solid transparent; background: transparent; color: var(--muted); font-size: 0.78rem; font-weight: 650; cursor: pointer; white-space: nowrap; transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease; }\n\
.ws-tab:hover { background: color-mix(in srgb, var(--ink) 6%, transparent); color: var(--ink); }\n\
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
:root:has(#view-all:checked) .ws-tab[for=\"view-all\"] { background: var(--elev); border-color: var(--border-hi); color: var(--ink); box-shadow: 0 1px 2px rgba(0, 0, 0, 0.12); }\n\
:root:has(#t3-pf-all:checked) .ws-tab[for=\"t3-pf-all\"],\n\
:root:has(#t3-pf-claude:checked) .ws-tab[for=\"t3-pf-claude\"],\n\
:root:has(#t3-pf-codex:checked) .ws-tab[for=\"t3-pf-codex\"],\n\
:root:has(#t3-pf-opencode:checked) .ws-tab[for=\"t3-pf-opencode\"],\n\
:root:has(#t3-pf-local:checked) .ws-tab[for=\"t3-pf-local\"] { background: var(--elev); border-color: var(--border-hi); color: var(--ink); }\n\
:root:has(#t3-pf-claude:checked) .t3-thread-item:not([data-provider=\"claude\"]),\n\
:root:has(#t3-pf-codex:checked) .t3-thread-item:not([data-provider=\"codex\"]),\n\
:root:has(#t3-pf-opencode:checked) .t3-thread-item:not([data-provider=\"opencode\"]),\n\
:root:has(#t3-pf-local:checked) .t3-thread-item:not([data-provider=\"local\"]) { display: none; }\n\
.ws-thread-shell { max-width: 820px; margin: 0 auto; display: flex; flex-direction: column; gap: var(--sp-section-gap); }\n\
.ws-thread-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--sp-item-gap); }\n\
.ws-composer { margin-top: var(--sp-item-gap); padding: var(--sp-card-pad); border-radius: var(--r-md); border: 1px solid var(--border-hi); background: var(--panel); box-shadow: var(--shadow-card); }\n\
.ws-collapse { border: 1px solid var(--border); border-radius: var(--r-ctrl); padding: var(--sp-row-py) var(--sp-row-px); background: var(--elev); }\n\
.ws-collapse > summary { cursor: pointer; font-size: 0.78rem; font-weight: 650; color: var(--muted); list-style: none; }\n\
.ws-collapse > summary::-webkit-details-marker { display: none; }\n\
.ws-collapse[open] { padding: var(--sp-card-pad); }\n\
:root:has(#srx-approvals:target) .ws-view[data-view=\"control\"] { display: block; }\n\
:root:has(#view-workbench:focus-visible) .ws-tab[for=\"view-workbench\"],\n\
:root:has(#view-threads:focus-visible) .ws-tab[for=\"view-threads\"],\n\
:root:has(#view-workflows:focus-visible) .ws-tab[for=\"view-workflows\"],\n\
:root:has(#view-diff:focus-visible) .ws-tab[for=\"view-diff\"],\n\
:root:has(#view-control:focus-visible) .ws-tab[for=\"view-control\"],\n\
:root:has(#view-plugins:focus-visible) .ws-tab[for=\"view-plugins\"],\n\
:root:has(#view-settings:focus-visible) .ws-tab[for=\"view-settings\"],\n\
:root:has(#view-all:focus-visible) .ws-tab[for=\"view-all\"],\n\
:root:has(#mode-day:focus-visible) .mode-opt[for=\"mode-day\"],\n\
:root:has(#mode-auto:focus-visible) .mode-opt[for=\"mode-auto\"],\n\
:root:has(#mode-night:focus-visible) .mode-opt[for=\"mode-night\"],\n\
:root:has(#density-compact:focus-visible) .density-pill[for=\"density-compact\"],\n\
:root:has(#density-normal:focus-visible) .density-pill[for=\"density-normal\"],\n\
:root:has(#density-comfortable:focus-visible) .density-pill[for=\"density-comfortable\"],\n\
:root:has(#cvd-safe:focus-visible) .cvd-pill,\n\
:root:has(#plan-all:focus-visible) .plan-tab[for=\"plan-all\"],\n\
:root:has(#plan-done:focus-visible) .plan-tab[for=\"plan-done\"],\n\
:root:has(#plan-todo:focus-visible) .plan-tab[for=\"plan-todo\"],\n\
:root:has(#plan-backlog:focus-visible) .plan-tab[for=\"plan-backlog\"],\n\
:root:has(#morph-auto:focus-visible) .morph-opt[for=\"morph-auto\"],\n\
:root:has(#morph-f0:focus-visible) .morph-opt[for=\"morph-f0\"],\n\
:root:has(#morph-f1:focus-visible) .morph-opt[for=\"morph-f1\"],\n\
:root:has(#morph-f2:focus-visible) .morph-opt[for=\"morph-f2\"],\n\
:root:has(#morph-f3:focus-visible) .morph-opt[for=\"morph-f3\"],\n\
:root:has(#morph-f4:focus-visible) .morph-opt[for=\"morph-f4\"],\n\
:root:has(#morph-f5:focus-visible) .morph-opt[for=\"morph-f5\"],\n\
:root:has(#chrome-canvas:focus-visible) .morph-opt[for=\"chrome-canvas\"],\n\
:root:has(#chrome-quiet:focus-visible) .morph-opt[for=\"chrome-quiet\"],\n\
:root:has(#chrome-pinned:focus-visible) .morph-opt[for=\"chrome-pinned\"],\n\
:root:has(#t3-pf-all:focus-visible) .ws-tab[for=\"t3-pf-all\"],\n\
:root:has(#t3-pf-claude:focus-visible) .ws-tab[for=\"t3-pf-claude\"],\n\
:root:has(#t3-pf-codex:focus-visible) .ws-tab[for=\"t3-pf-codex\"],\n\
:root:has(#t3-pf-opencode:focus-visible) .ws-tab[for=\"t3-pf-opencode\"],\n\
:root:has(#t3-pf-local:focus-visible) .ws-tab[for=\"t3-pf-local\"] { outline: 2px solid var(--border-hi); outline-offset: 2px; }\n\
.ws-pop { margin: 0; inset: auto 1rem auto auto; top: calc(var(--header-h) + 8px); width: min(360px, calc(100vw - 2rem)); padding: var(--sp-card-pad); border-radius: var(--r-md); border: 1px solid var(--border-hi); background: var(--panel); color: var(--ink); box-shadow: 0 18px 42px rgba(0, 0, 0, 0.42); }\n\
.ws-pop::backdrop { background: transparent; }\n\
.card { padding: var(--sp-card-pad); }\n\
.card-spacer { margin-top: var(--sp-section-gap); }\n\
.grid, .ws-grid, .ws-main-col { gap: var(--sp-section-gap); }\n\
.file-list, .audit-list, .hit-list, .plan-list, .pills { gap: var(--sp-item-gap); }\n\
.file-row, .audit-row, .plan-row { min-height: var(--sp-row-h); padding: var(--sp-row-py) var(--sp-row-px); }\n\
.approval-capsule-active { padding: var(--sp-capsule-pad); display: flex; flex-direction: column; gap: var(--sp-capsule-gap); }\n\
.density-switch { display: inline-flex; align-items: center; gap: 3px; padding: 3px; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: color-mix(in srgb, var(--ink) 7%, var(--panel)); box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.08); }\n\
.density-pill { display: inline-flex; align-items: center; padding: 0.2rem 0.6rem; border-radius: var(--r-inner); border: 1px solid transparent; background: transparent; font-size: 0.72rem; font-weight: 650; color: var(--muted); cursor: pointer; }\n\
:root:has(#density-compact:checked) .density-pill[for=\"density-compact\"],\n\
:root:has(#density-normal:checked) .density-pill[for=\"density-normal\"],\n\
:root:has(#density-comfortable:checked) .density-pill[for=\"density-comfortable\"] { background: var(--accent); color: var(--cta-ink); }\n\
.dx-kbd { display: inline-block; padding: 0.12rem 0.42rem; border-radius: var(--r-xs); border: 1px solid var(--border-hi); background: var(--elev); font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; color: var(--accent-hi); }\n\
.wt-wf-row { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; margin-top: 0.35rem; }\n\
.thread-card { display: flex; flex-direction: column; gap: var(--sp-item-gap); padding: var(--sp-card-pad); border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev); margin-bottom: var(--sp-item-gap); }\n\
.ws-jump { text-decoration: none; cursor: pointer; }\n\
.ws-jump:hover { border-color: var(--border-hi); color: var(--ink); }\n\
/* --- Zero-JS Adaptive Fidelity FX Popover & F0-F5 Morph Transforms --- */\n\
.morph-trigger { display: inline-flex; align-items: center; gap: 0.3rem; font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; background: var(--elev); color: var(--accent-hi); border: 1px solid var(--border-hi); border-radius: var(--r-ctrl); padding: 0.2rem 0.56rem; cursor: pointer; }\n\
.morph-trigger:hover { background: var(--panel); color: var(--ink); }\n\
.morph-trigger-val::after { content: \"Auto\"; color: var(--muted); font-weight: 600; }\n\
:root:has(#morph-f0:checked) .morph-trigger-val::after { content: \"F0\"; color: var(--ink); }\n\
:root:has(#morph-f1:checked) .morph-trigger-val::after { content: \"F1\"; color: var(--ink); }\n\
:root:has(#morph-f2:checked) .morph-trigger-val::after { content: \"F2\"; color: var(--ink); }\n\
:root:has(#morph-f3:checked) .morph-trigger-val::after { content: \"F3\"; color: var(--accent-hi); }\n\
:root:has(#morph-f4:checked) .morph-trigger-val::after { content: \"F4\"; color: var(--accent-hi); }\n\
:root:has(#morph-f5:checked) .morph-trigger-val::after { content: \"F5\"; color: var(--accent-hi); }\n\
:root:has(#morph-f4:checked) .morph-trigger, :root:has(#morph-f5:checked) .morph-trigger { border-color: var(--accent); box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent) 45%, transparent), 0 0 14px color-mix(in srgb, var(--accent) 28%, transparent); }\n\
.morph-pop { margin: 0; inset: auto 1rem auto auto; top: var(--header-h); width: min(312px, calc(100vw - 2rem)); padding: 0.75rem; border-radius: var(--r-md); border: 1px solid var(--border-hi); background: var(--panel); color: var(--ink); box-shadow: 0 18px 42px rgba(0, 0, 0, 0.42); }\n\
.morph-pop::backdrop { background: transparent; }\n\
.morph-pop-hd { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem; font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em; color: var(--muted); }\n\
.morph-auto-row { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; }\n\
.morph-auto-pill { padding: 0.24rem 0.65rem; min-height: 28px; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: var(--elev); }\n\
.morph-seg { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 3px; padding: 3px; border-radius: var(--r-ctrl); border: 1px solid var(--border); background: color-mix(in srgb, var(--ink) 7%, var(--panel)); box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.08); }\n\
.morph-opt { display: inline-flex; align-items: center; justify-content: center; min-height: 30px; border-radius: var(--r-inner); border: 1px solid transparent; background: transparent; font-family: var(--font-mono); font-size: 0.7rem; font-weight: 700; color: var(--muted); cursor: pointer; }\n\
.morph-opt:hover { color: var(--ink); background: var(--panel); }\n\
.morph-cap-box { margin: 0.48rem 0 0; font-size: 0.7rem; color: var(--muted); line-height: 1.35; }\n\
.morph-cap { display: none; }\n\
:root:has(#morph-auto:checked) .morph-cap--auto,\n\
:root:has(#morph-f0:checked) .morph-cap--f0,\n\
:root:has(#morph-f1:checked) .morph-cap--f1,\n\
:root:has(#morph-f2:checked) .morph-cap--f2,\n\
:root:has(#morph-f3:checked) .morph-cap--f3,\n\
:root:has(#morph-f4:checked) .morph-cap--f4,\n\
:root:has(#morph-f5:checked) .morph-cap--f5 { display: block; }\n\
:root:has(#morph-auto:checked) .morph-opt[for=\"morph-auto\"],\n\
:root:has(#morph-auto:checked) .morph-opt[value=\"auto\"],\n\
:root:has(#morph-f0:checked) .morph-opt[for=\"morph-f0\"],\n\
:root:has(#morph-f0:checked) .morph-opt[value=\"f0\"],\n\
:root:has(#morph-f1:checked) .morph-opt[for=\"morph-f1\"],\n\
:root:has(#morph-f1:checked) .morph-opt[value=\"f1\"],\n\
:root:has(#morph-f2:checked) .morph-opt[for=\"morph-f2\"],\n\
:root:has(#morph-f2:checked) .morph-opt[value=\"f2\"],\n\
:root:has(#morph-f3:checked) .morph-opt[for=\"morph-f3\"],\n\
:root:has(#morph-f3:checked) .morph-opt[value=\"f3\"],\n\
:root:has(#morph-f4:checked) .morph-opt[for=\"morph-f4\"],\n\
:root:has(#morph-f4:checked) .morph-opt[value=\"f4\"],\n\
:root:has(#morph-f5:checked) .morph-opt[for=\"morph-f5\"],\n\
:root:has(#morph-f5:checked) .morph-opt[value=\"f5\"] { background: var(--accent); color: var(--cta-ink); }\n\
:root:has(#morph-f0:checked) body, :root:has(#morph-f0:checked) .card { font-family: var(--font-mono); }\n\
:root:has(#morph-f0:checked) .card, :root:has(#morph-f0:checked) .ws-nav, :root:has(#morph-f0:checked) .thread-card, :root:has(#morph-f0:checked) .morph-pop, :root:has(#morph-f0:checked) .ws-tab, :root:has(#morph-f0:checked) .ws-pop, :root:has(#morph-f0:checked) .ws-kbd-pop { border-radius: 0; border-style: dashed; box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f0:checked) * { transition: none !important; animation: none !important; }\n\
:root:has(#morph-f1:checked) .card, :root:has(#morph-f1:checked) .ws-nav, :root:has(#morph-f1:checked) .thread-card, :root:has(#morph-f1:checked) .morph-pop, :root:has(#morph-f1:checked) .ws-pop, :root:has(#morph-f1:checked) .ws-kbd-pop { border-radius: 2px; box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f1:checked) * { transition: none !important; animation: none !important; }\n\
:root:has(#morph-f2:checked) .card, :root:has(#morph-f2:checked) .ws-nav, :root:has(#morph-f2:checked) .morph-pop, :root:has(#morph-f2:checked) .ws-pop, :root:has(#morph-f2:checked) .ws-kbd-pop { border-radius: var(--r-sm); box-shadow: none; backdrop-filter: none; }\n\
:root:has(#morph-f3:checked) .card, :root:has(#morph-f3:checked) .thread-card, :root:has(#morph-f3:checked) .ws-kbd-pop { border-radius: var(--r-md); box-shadow: 0 10px 26px rgba(0, 0, 0, 0.24); border-color: var(--border-hi); }\n\
:root:has(#morph-f4:checked) body { background-image: radial-gradient(880px 400px at 14% -6%, color-mix(in srgb, var(--accent) 22%, transparent), transparent 64%); background-attachment: fixed; }\n\
:root:has(#morph-f4:checked) .site-header, :root:has(#morph-f4:checked) .ws-nav, :root:has(#morph-f4:checked) .morph-pop, :root:has(#morph-f4:checked) .ws-pop, :root:has(#morph-f4:checked) .ws-kbd-pop { background: color-mix(in srgb, var(--panel) 80%, transparent); backdrop-filter: blur(14px) saturate(1.3); border-color: color-mix(in srgb, var(--accent) 32%, var(--border-hi)); }\n\
:root:has(#morph-f4:checked) .card, :root:has(#morph-f4:checked) .thread-card { border-radius: var(--r-md); background: color-mix(in srgb, var(--panel) 88%, transparent); border-color: color-mix(in srgb, var(--accent) 32%, var(--border-hi)); }\n\
:root:has(#morph-f5:checked) body { background-image: radial-gradient(960px 440px at 12% -6%, color-mix(in srgb, var(--accent) 32%, transparent), transparent 64%), radial-gradient(780px 400px at 88% 6%, color-mix(in srgb, var(--accent-hi) 24%, transparent), transparent 62%); background-attachment: fixed; }\n\
:root:has(#morph-f5:checked) .site-header, :root:has(#morph-f5:checked) .ws-nav, :root:has(#morph-f5:checked) .morph-pop, :root:has(#morph-f5:checked) .ws-pop, :root:has(#morph-f5:checked) .ws-kbd-pop { background: color-mix(in srgb, var(--panel) 72%, transparent); backdrop-filter: blur(20px) saturate(1.5); border-color: color-mix(in srgb, var(--accent) 44%, var(--border-hi)); }\n\
:root:has(#morph-f5:checked) .card, :root:has(#morph-f5:checked) .thread-card { border-radius: var(--r-lg); background: color-mix(in srgb, var(--panel) 82%, transparent); backdrop-filter: blur(14px) saturate(1.35); border-color: color-mix(in srgb, var(--accent) 48%, var(--border-hi)); box-shadow: inset 0 1px 0 color-mix(in srgb, var(--ink) 20%, transparent), 0 18px 42px rgba(0, 0, 0, 0.38), 0 0 0 1px color-mix(in srgb, var(--accent) 24%, transparent); }\n\
.approval-capsule-active, .badge { backdrop-filter: none !important; box-shadow: none !important; border-style: solid !important; }\n\\
:root:has(#cvd-safe:checked) .card, :root:has(#cvd-safe:checked) .morph-pop, :root:has(#cvd-safe:checked) .ws-pop, :root:has(#cvd-safe:checked) .ws-kbd-pop, :root:has(#cvd-safe:checked) .site-header[data-chrome-surface=\"top\"], :root:has(#cvd-safe:checked) .srx-canvas-chrome, :root:has(#cvd-safe:checked) .srx-zone0-capsule, :root:has(#cvd-safe:checked) .tv-card { border-color: var(--border-hi); }\n\
@media (forced-colors: active) {\n\
  .ws-tab, .plan-tab, .density-pill, .morph-opt, .btn, .site-header[data-chrome-surface=\"top\"], .srx-canvas-chrome, .srx-zone0-capsule, .card, .tv-card { border: 1px solid ButtonText; }\n\
  :root:has(#view-workbench:checked) .ws-tab[for=\"view-workbench\"], :root:has(#view-threads:checked) .ws-tab[for=\"view-threads\"], :root:has(#view-workflows:checked) .ws-tab[for=\"view-workflows\"], :root:has(#view-diff:checked) .ws-tab[for=\"view-diff\"], :root:has(#view-control:checked) .ws-tab[for=\"view-control\"], :root:has(#view-plugins:checked) .ws-tab[for=\"view-plugins\"], :root:has(#view-settings:checked) .ws-tab[for=\"view-settings\"], :root:has(#view-all:checked) .ws-tab[for=\"view-all\"], :root:has(#plan-all:checked) .plan-tab[for=\"plan-all\"], :root:has(#plan-done:checked) .plan-tab[for=\"plan-done\"], :root:has(#plan-todo:checked) .plan-tab[for=\"plan-todo\"], :root:has(#plan-backlog:checked) .plan-tab[for=\"plan-backlog\"], :root:has(#density-compact:checked) .density-pill[for=\"density-compact\"], :root:has(#density-normal:checked) .density-pill[for=\"density-normal\"], :root:has(#density-comfortable:checked) .density-pill[for=\"density-comfortable\"], :root:has(#morph-auto:checked) .morph-opt[for=\"morph-auto\"], :root:has(#morph-f0:checked) .morph-opt[for=\"morph-f0\"], :root:has(#morph-f1:checked) .morph-opt[for=\"morph-f1\"], :root:has(#morph-f2:checked) .morph-opt[for=\"morph-f2\"], :root:has(#morph-f3:checked) .morph-opt[for=\"morph-f3\"], :root:has(#morph-f4:checked) .morph-opt[for=\"morph-f4\"], :root:has(#morph-f5:checked) .morph-opt[for=\"morph-f5\"], :root:has(#chrome-canvas:checked) .morph-opt[for=\"chrome-canvas\"], :root:has(#chrome-quiet:checked) .morph-opt[for=\"chrome-quiet\"], :root:has(#chrome-pinned:checked) .morph-opt[for=\"chrome-pinned\"] { background: Highlight; color: HighlightText; border-color: Highlight; forced-color-adjust: none; }\n\
}\n\
@media (pointer: coarse) { .btn, .fam-pill, .plan-tab, .mode-opt, .cvd-pill, .density-pill, .morph-opt, .ws-tab, .file-row, .plan-row, a.badge { min-height: 44px; min-width: 44px; } }\n\
@media (prefers-reduced-motion: reduce) { .ws-tab, .morph-trigger, .morph-opt, .card, .srx-canvas-chrome, .site-header[data-chrome-surface=\"top\"], .srx-canvas-footer { transition: none !important; animation: none !important; } }\n\
.srx-widget { font-size: 0.875rem; min-width: 0; }\n\
.srx-widget-marker { font-family: var(--font-mono); margin-right: 0.25rem; }\n\
.srx-widget-muted { color: var(--muted); }\n\
.srx-widget-accent { color: var(--accent); }\n\
.srx-widget-pass { color: var(--pass, var(--accent)); }\n\
.srx-widget-warn { color: var(--warn, var(--accent-hi)); }\n\
.srx-widget-fail { color: var(--fail, var(--accent)); }\n\
.srx-widget-info { color: var(--muted); }\n\
.srx-widget-status-bar { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.5rem; padding: 0.35rem 0.6rem; border: 1px solid var(--border); border-radius: var(--r-sm); background: var(--panel); }\n\
.srx-widget-progress { margin: 0.5rem 0; }\n\
.srx-widget-progress-head { display: flex; justify-content: space-between; gap: 0.5rem; margin-bottom: 0.25rem; }\n\
.srx-widget-progress-bar { width: 100%; height: 0.5rem; }\n\
.srx-canvas-chrome { position: fixed; top: 0; left: 0; right: 0; opacity: 0; transition: opacity 150ms ease; z-index: 40; }\n\
.srx-canvas-chrome:hover, .srx-canvas-chrome:focus-within { opacity: 1; }\n\
details.srx-canvas-disclosure > summary { cursor: pointer; list-style: none; }\n\
details.srx-canvas-disclosure > summary::-webkit-details-marker { display: none; }\n\
.srx-canvas-disclosure { position: relative; }\n\
.srx-zone0-capsule { position: relative; opacity: 1 !important; visibility: visible !important; z-index: 9999; padding: 0.5rem 0.75rem; background: var(--panel); border: 1px solid var(--border-hi); border-radius: var(--r-sm); }\n\
:root:has(#chrome-canvas:checked) .morph-opt[for=\"chrome-canvas\"], :root:has(#chrome-quiet:checked) .morph-opt[for=\"chrome-quiet\"], :root:has(#chrome-pinned:checked) .morph-opt[for=\"chrome-pinned\"] { background: var(--accent); color: var(--cta-ink); border-color: var(--accent); }\n\
:root:has(#chrome-canvas:checked) .site-header[data-chrome-surface=\"top\"] { position: fixed; top: 0; left: 0; right: 0; opacity: 0; transition: opacity 150ms ease; z-index: 40; }\n\
:root:has(#chrome-canvas:checked) .site-header[data-chrome-surface=\"top\"]:hover, :root:has(#chrome-canvas:checked) .site-header[data-chrome-surface=\"top\"]:focus-within, :root:has(#chrome-canvas:checked) .site-header[data-chrome-surface=\"top\"]:has(#srx-morph-pop:popover-open) { opacity: 1; }\n\
:root:has(#chrome-canvas:checked) .srx-canvas-footer { position: fixed; bottom: 0; left: 0; right: 0; opacity: 0; transition: opacity 150ms ease; z-index: 35; background: var(--panel); }\n\
:root:has(#chrome-canvas:checked) .srx-canvas-footer:hover, :root:has(#chrome-canvas:checked) .srx-canvas-footer:focus-within { opacity: 1; }\n\
:root:has(#chrome-canvas:checked) .wrap[data-chrome-posture=\"canvas\"] .card { border-color: transparent; box-shadow: none; }\n\
:root:has(#chrome-quiet:checked) .site-header[data-chrome-surface=\"top\"] { position: sticky; opacity: 1; }\n\
:root:has(#chrome-quiet:checked) .srx-canvas-footer { position: static; opacity: 1; }\n\
:root:has(#chrome-quiet:checked) .wrap[data-chrome-posture=\"canvas\"] .card { border-color: transparent; }\n\
:root:has(#chrome-pinned:checked) .site-header[data-chrome-surface=\"top\"] { position: sticky; opacity: 1; }\n\
:root:has(#chrome-pinned:checked) .srx-canvas-footer { position: static; opacity: 1; }\n\
:root:has(#chrome-pinned:checked) .wrap[data-chrome-posture=\"canvas\"] .card { border-color: var(--border); }\n\
.tv-shell[data-tv-borderless=\"true\"] .tv-card { border-color: transparent; box-shadow: none; }\n\
.tv-shell[data-tv-borderless=\"true\"] .tv-card.tv-focused { outline: 3px solid var(--accent-hi); outline-offset: 2px; border-color: var(--accent-hi); }\n\
@media (prefers-contrast: more) { .srx-canvas-chrome, .site-header[data-chrome-surface=\"top\"], .srx-zone0-capsule, .card, .tv-card { border: 1px solid var(--border); } }\n\
.logseq-shell { display: grid; grid-template-columns: 220px minmax(0, 1fr); gap: var(--sp-section-gap); max-width: 1200px; margin: 0 auto; padding: var(--sp-card-pad); }\n\
@media (max-width: 820px) { .logseq-shell { grid-template-columns: 1fr; } }\n\
.logseq-sidebar { display: flex; flex-direction: column; gap: 0.4rem; padding: var(--sp-card-pad); border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); align-self: start; }\n\
.logseq-sidebar a { display: block; padding: 0.25rem 0.5rem; border-radius: var(--r-sm); text-decoration: none; }\n\
.logseq-sidebar a:hover { background: var(--elev); }\n\
.logseq-quick-find { display: flex; gap: 0.25rem; }\n\
.logseq-quick-find input { min-width: 0; flex: 1; }\n\
.outliner-blocks { list-style: none; padding-left: 0; margin: 0.75rem 0; }\n\
.outliner-blocks li { position: relative; padding: 0.22rem 0.4rem; margin: 0.1rem 0; border-radius: var(--r-sm); }\n\
.outliner-blocks li[data-depth=\"1\"] { margin-left: 1.25rem; border-left: 1px solid var(--border); padding-left: 0.65rem; }\n\
.outliner-blocks li[data-depth=\"2\"] { margin-left: 2.5rem; border-left: 1px solid var(--border); padding-left: 0.65rem; }\n\
.outliner-blocks li[data-depth=\"3\"] { margin-left: 3.75rem; border-left: 1px solid var(--border); padding-left: 0.65rem; }\n\
.outliner-blocks li[data-depth=\"4\"] { margin-left: 5rem; border-left: 1px solid var(--border); padding-left: 0.65rem; }\n\
.outliner-blocks li[data-depth=\"5\"], .outliner-blocks li[data-depth=\"6\"] { margin-left: 6.25rem; border-left: 1px solid var(--border); padding-left: 0.65rem; }\n\
.outliner-blocks li form { display: inline; margin: 0 0.15rem; }\n\
.outliner-blocks li form button { padding: 0.05rem 0.32rem; font-size: 0.75rem; border-radius: var(--r-xs); }\n\
.bullet-zoom { text-decoration: none; font-weight: 700; color: var(--accent-hi); margin-right: 0.25rem; }\n\
.ns-breadcrumbs, .zoom-breadcrumbs { display: flex; flex-wrap: wrap; gap: 0.3rem; padding: 0.35rem 0.6rem; margin: 0.5rem 0; border: 1px solid var(--border); border-radius: var(--r-sm); background: var(--panel); font-size: 0.85rem; }\n\
.ns-hierarchy, .alias-mentions { margin-top: 1rem; padding: var(--sp-card-pad); border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); }\n\
.query-table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; font-size: 0.88rem; }\n\
.query-table th, .query-table td { border: 1px solid var(--border); padding: 0.35rem 0.5rem; text-align: left; }\n\
.logseq-sb-sec { margin-top: 0.5rem; padding-top: 0.4rem; border-top: 1px solid var(--border); font-size: 0.82rem; }\n\
.journal-day { margin-top: 0.9rem; padding: var(--sp-card-pad); border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); }\n\
.logseq-shell-split { grid-template-columns: 220px minmax(0, 1fr) 300px; max-width: 1480px; }\n\
@media (max-width: 1080px) { .logseq-shell-split { grid-template-columns: 220px minmax(0, 1fr); } }\n\
.logseq-right-sidebar { display: flex; flex-direction: column; gap: 0.4rem; padding: var(--sp-card-pad); border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); align-self: start; }\n\
.rsb-head { display: flex; justify-content: space-between; align-items: center; padding-bottom: 0.35rem; border-bottom: 1px solid var(--border); }\n\
.srx-ed-shell { max-width: 1440px; margin: 0 auto; padding: 0.75rem 1rem 1.25rem; display: flex; flex-direction: column; gap: 0.6rem; }\n\
.srx-ed-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.45rem 0.75rem; border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); }\n\
.srx-ed-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }\n\
.srx-ed-tab { display: inline-flex; align-items: center; gap: 0.3rem; padding: 0.18rem 0.58rem; border-radius: var(--r-sm); background: var(--elev); border: 1px solid var(--border-hi); font-family: var(--font-mono); font-size: 0.78rem; color: var(--ink); }\n\
.srx-ed-crumbs { font-family: var(--font-mono); font-size: 0.75rem; color: var(--muted); }\n\
.srx-ed-toolbar { display: flex; flex-direction: column; gap: 0.35rem; padding: 0.5rem 0.75rem; border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); }\n\
.srx-ed-form { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }\n\
.srx-ed-form input[type=\"text\"], .srx-ed-form input[type=\"number\"] { min-width: 0; padding: 0.28rem 0.5rem; border: 1px solid var(--border); border-radius: var(--r-ctrl); background: var(--bg); color: var(--ink); font-family: var(--font-mono); font-size: 0.78rem; }\n\
.srx-ed-form input[name=\"find\"] { flex: 1 1 180px; }\n\
.srx-ed-form input[name=\"goto\"] { width: 92px; }\n\
.srx-ed-form button { padding: 0.28rem 0.7rem; border: 1px solid var(--border-hi); border-radius: var(--r-ctrl); background: var(--elev); color: var(--ink); font-size: 0.78rem; font-weight: 600; cursor: pointer; }\n\
.srx-ed-case { display: inline-flex; align-items: center; gap: 0.25rem; font-size: 0.75rem; color: var(--muted); }\n\
.srx-ed-hits { display: inline-flex; align-items: center; padding: 0.16rem 0.5rem; border-radius: var(--r-pill); background: var(--elev); border: 1px solid var(--border); font-family: var(--font-mono); font-size: 0.74rem; color: var(--accent-hi); }\n\
.srx-ed-hints { margin: 0; font-size: 0.72rem; color: var(--muted); font-family: var(--font-mono); }\n\
.srx-ed-body { display: grid; grid-template-columns: minmax(0, 1fr) 72px; gap: 0.5rem; align-items: stretch; }\n\
.srx-ed-canvas { border: 1px solid var(--border); border-radius: var(--r-md); background: var(--bg); overflow-x: auto; min-height: 220px; }\n\
.srx-ed-lines { list-style: none; margin: 0; padding: 0.4rem 0; font-family: var(--font-mono); font-size: 0.8rem; line-height: 1.45; }\n\
.srx-ed-line { display: grid; grid-template-columns: 3.6rem minmax(0, 1fr); gap: 0.6rem; padding: 0 0.65rem; white-space: pre; }\n\
.srx-ed-line-active { background: var(--elev); }\n\
.srx-ed-gutter { display: flex; justify-content: flex-end; align-items: center; gap: 0.25rem; color: var(--muted); user-select: none; }\n\
.srx-ed-bm { color: var(--accent-hi); font-size: 0.7rem; }\n\
.srx-ed-code { color: var(--ink); }\n\
.srx-ed-match { background: var(--elev); color: var(--accent-hi); border-radius: 2px; padding: 0 1px; outline: 1px solid var(--border-hi); }\n\
.srx-ed-match-active { background: var(--accent-hi); color: var(--bg); border-radius: 2px; padding: 0 1px; font-weight: 700; }\n\
.srx-ed-minimap { border: 1px solid var(--border); border-radius: var(--r-md); background: var(--panel); padding: 0.35rem 0.25rem; display: flex; flex-direction: column; gap: 2px; }\n\
.srx-ed-mm-row { display: block; height: 4px; border-radius: 1px; background: var(--elev); opacity: 0.55; }\n\
.srx-ed-mm-hit { background: var(--accent-hi); opacity: 0.9; }\n\
.srx-ed-mm-active { background: var(--ink); opacity: 0.95; }\n\
.srx-ed-mm-bm { outline: 1px solid var(--accent-hi); }\n\
.srx-ed-status { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding: 0.35rem 0.75rem; border: 1px solid var(--border); border-radius: var(--r-sm); background: var(--panel); font-family: var(--font-mono); font-size: 0.73rem; color: var(--muted); }\n\
.srx-ed-status-group { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }\n\
.srx-ed-status-pill { padding: 0.1rem 0.45rem; border-radius: var(--r-xs); background: var(--elev); border: 1px solid var(--border); color: var(--prose); }\n\
@media (max-width: 820px) { .srx-ed-body { grid-template-columns: minmax(0, 1fr); } .srx-ed-minimap { display: none; } }\n",
    );
    out
}

/// Resolves the pure-canvas chrome policy for `srx-web` (`0 B` JS, `INV-SURF-02`).
#[must_use]
pub const fn resolve_web_chrome_policy(
    posture: Option<srx_kit::ChromePosture>,
    from_repo_config: bool,
    pin_reasons: u8,
    auto_hc: bool,
    reduced_motion: bool,
) -> srx_kit::ResolvedChromePolicy {
    srx_kit::resolve_chrome_policy(srx_kit::ChromePolicyInput {
        surface: srx_kit::ChromePolicySurface::Web,
        requested_posture: posture,
        from_repo_config,
        pin_reasons,
        auto_hc,
        reduced_motion,
        accesskit_active: false,
        tabs_auto_hide: None,
        status_bar_auto_hide: None,
    })
}

/// Renders a top-level `Zone-0` `SafetyCapsule` banner outside hover strips and `<details>`.
///
/// Returns an empty string when no `Zone0PinReason` is active.
#[must_use]
pub fn render_web_canvas_zone0_banner(
    policy: &srx_kit::ResolvedChromePolicy,
    label: &str,
) -> String {
    if !policy.zone0_pierced {
        return String::new();
    }
    let safe_label = html_escape(label);
    format!(
        r#"<section class="srx-zone0-capsule" role="alert" aria-live="assertive">{safe_label}</section>"#
    )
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
    let mut defs = String::from("<defs>");
    let mut node_svg = String::new();
    for (idx, node) in model.nodes.iter().enumerate() {
        let Some(&(x, y)) = positions.get(node.id.as_str()) else {
            continue;
        };
        let cls = match node.status.as_str() {
            "done" => "dag-node dag-node--done",
            "backlog" => "dag-node dag-node--backlog",
            _ => "dag-node dag-node--todo",
        };
        let short_id = srx_kit::text::truncate_to_display_width(&node.id, 20);
        let short_lbl = srx_kit::text::truncate_to_display_width(&node.label, 20);
        let clip_id = format!("dag-clip-{idx}");
        defs.push_str(&format!(
            "<clipPath id=\"{clip_id}\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"4\"></rect></clipPath>",
            x + 6,
            y + 2,
            node_w - 12,
            node_h - 4,
        ));
        node_svg.push_str(&format!(
            "<g class=\"{cls}\"><rect x=\"{x}\" y=\"{y}\" width=\"{node_w}\" height=\"{node_h}\" rx=\"8\"></rect>\
<g clip-path=\"url(#{clip_id})\">\
<text class=\"dag-node-key\" x=\"{}\" y=\"{}\">{}</text>\
<text class=\"dag-node-lbl\" x=\"{}\" y=\"{}\">{}</text></g></g>",
            x + 10,
            y + 18,
            html_escape(&short_id),
            x + 10,
            y + 34,
            html_escape(&short_lbl),
        ));
    }
    defs.push_str("</defs>");
    out.push_str(&defs);
    out.push_str(&node_svg);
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

/// Percent-encodes a URL query component per RFC 3986 unreserved bytes.
#[must_use]
pub fn url_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn family_radios(selected_family: &str) -> String {
    let mut out = String::new();
    for &(slug, _, _, _) in TRINITY_FAMILIES {
        let chk = if slug == selected_family {
            " checked"
        } else {
            ""
        };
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

fn sanitize_single_line_badge(raw: &str) -> String {
    srx_kit::sanitize_lane_b_display(raw)
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

fn sanitize_active_proximity(proximity: &ProximitySurfaceView) -> Option<ProximitySurfaceView> {
    if !proximity.is_active_posture_valid() {
        return None;
    }
    let mut clean = proximity.clone();
    clean.badge_label = sanitize_single_line_badge(&clean.badge_label);
    clean.hostname_exposure_warning = sanitize_single_line_badge(&clean.hostname_exposure_warning);
    clean.controller_power_disclosure =
        sanitize_single_line_badge(&clean.controller_power_disclosure);
    clean.oversize_fallback_hint = sanitize_single_line_badge(&clean.oversize_fallback_hint);
    clean.pairing_sheet = None;
    clean.validate().ok().map(|()| clean)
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
    let clean_airgap = sanitize_single_line_badge(&airgap.badge_label);
    let primary_label = if clean_airgap.trim().is_empty() {
        format!("{egress:?}")
    } else {
        clean_airgap
    };
    let mut out = format!(
        "<span class=\"badge badge-info\">{}</span>",
        html_escape(&primary_label)
    );
    if let Some(clean) = sanitize_active_proximity(proximity) {
        out.push_str(&format!(
            "<span class=\"badge badge-warn\" title=\"{}\">{}</span>",
            html_escape(&clean.hostname_exposure_warning),
            html_escape(&clean.badge_label),
        ));
        if clean.transport_mode.is_some()
            && let Some(spool) = clean.dtn_spool_summary()
        {
            let clean_spool = sanitize_single_line_badge(&spool);
            if !clean_spool.is_empty() {
                out.push_str(&format!(
                    "<span class=\"badge badge-info\">{}</span>",
                    html_escape(&clean_spool)
                ));
            }
        }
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

/// Renders a read-only Sharbh Identity badge (`ID:<N>D`, `ID:<N>D+PQ`, or `ID:LOCAL-ONLY`, zero `<script>`/`style=`).
pub fn render_identity_status_badge_html(egress: EgressTier, view: &IdentityStatusView) -> String {
    if !view.active {
        return String::new();
    }
    let effective = if egress == EgressTier::AirgapLocal {
        view.with_airgap_override()
    } else {
        view.clone()
    };
    let Some(label) = effective.badge_label() else {
        return String::new();
    };
    let cls = if effective.is_airgap_paused() {
        "badge-warn"
    } else {
        "badge-info"
    };
    if let Some(title) = effective.detail_summary() {
        format!(
            "<span class=\"badge {cls}\" title=\"{}\">{}</span>",
            html_escape(&title),
            html_escape(&label)
        )
    } else {
        format!("<span class=\"badge {cls}\">{}</span>", html_escape(&label))
    }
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
    let mesh_sev = if banner.hold_reason.is_some() {
        srx_kit::ToastSeverity::Warn
    } else if banner.enabled && banner.paused_until_ns.is_none() {
        srx_kit::ToastSeverity::Pass
    } else {
        srx_kit::ToastSeverity::Info
    };
    let status_bar = srx_kit::StatusToastBarModel::new(
        1,
        "Mesh Status",
        vec![
            srx_kit::StatusSegment::new(1, format!("state: {hold_text}"), mesh_sev),
            srx_kit::StatusSegment::new(
                2,
                format!("peers: {}", banner.peers.len()),
                srx_kit::ToastSeverity::Info,
            ),
        ],
    );
    let status_html =
        crate::widgets::render_status_toast_bar_html("mesh-status", &status_bar, 0, false);
    format!(
        "<div class=\"card card-spacer\">\
<h2>Compute &amp; Inference Mesh ({badge})</h2>\
<dl class=\"kv\">\
<dt>paired_peers</dt><dd>{peer_count}</dd>\
<dt>peers</dt><dd>{peers_list}</dd>\
<dt>state</dt><dd>{hold_text}</dd>\
<dt>inspect</dt><dd><code>srx mesh status</code></dd>\
</dl>\
{status_html}\
</div>\n",
        badge = html_escape(&badge),
        peer_count = banner.peers.len(),
        peers_list = peers_list,
        hold_text = html_escape(&hold_text),
        status_html = status_html,
    )
}

/// Renders a strictly read-only Sharbh Identity detail card (zero `<script>`, `style=`, `<form>`, `<button>`).
pub fn render_identity_detail_card_html(
    egress: EgressTier,
    is_kiosk: bool,
    detail: &IdentityDetailView,
) -> String {
    if !detail.status.active {
        return String::new();
    }
    let mut effective = if egress == EgressTier::AirgapLocal {
        detail.with_airgap_override()
    } else {
        detail.clone()
    };
    if is_kiosk {
        effective = effective.for_kiosk();
    }
    let badge = effective
        .status
        .badge_label()
        .unwrap_or_else(|| "ID".to_owned());
    let srx_id = effective
        .status
        .srx_id_short
        .as_deref()
        .unwrap_or("[REDACTED]");
    let pqc_state = if effective.status.pqc_xwing_active {
        "Active (v2)"
    } else {
        "Classical (v1)"
    };
    let sync_posture = if effective.status.is_airgap_paused() {
        "Airgap Local-Only"
    } else {
        "Active"
    };
    let vaults_html = if effective.vault_epochs.is_empty() {
        "none".to_owned()
    } else {
        effective
            .vault_epochs
            .iter()
            .map(|v| {
                let pq = if v.pqc_xwing { "v2 X-Wing" } else { "v1" };
                html_escape(&format!(
                    "V{} {} (epoch {}, {pq})",
                    v.vault_id, v.vault_label, v.current_epoch
                ))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let body_rows = if effective.kiosk_filtered {
        "<dt>kiosk_guard</dt><dd>Devices, federation, and profiles hidden in kiosk mode (Vault 0 only).</dd>".to_owned()
    } else {
        let devices_html = if effective.devices.is_empty() {
            html_escape(&format!(
                "{} active, {} revoked (list unavailable)",
                effective.status.device_count, effective.status.revoked_count
            ))
        } else {
            effective
                .devices
                .iter()
                .map(|d| {
                    let state = if d.revoked { "revoked" } else { "active" };
                    html_escape(&format!(
                        "{} [{} / {}] {} ({state})",
                        d.device_label, d.surface_label, d.role_label, d.node_id_short
                    ))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let fed_html = if effective.federation.is_empty() {
            "none".to_owned()
        } else {
            effective
                .federation
                .iter()
                .map(|f| {
                    let state = if f.revoked { "revoked" } else { "active" };
                    html_escape(&format!(
                        "{} {} -> {} ({state})",
                        f.kind_label, f.issuer, f.subject
                    ))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let prof_html = if effective.profiles.is_empty() {
            "none".to_owned()
        } else {
            effective
                .profiles
                .iter()
                .map(|p| {
                    let tag = match (p.active, p.is_default) {
                        (true, true) => " (active, default)",
                        (true, false) => " (active)",
                        (false, true) => " (default)",
                        (false, false) => "",
                    };
                    html_escape(&format!("{}{tag}", p.slug))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "<dt>devices</dt><dd>{devices_html}</dd>\
<dt>federation</dt><dd>{fed_html}</dd>\
<dt>profiles</dt><dd>{prof_html}</dd>\
<dt>inspect</dt><dd><code>srx id status</code></dd>"
        )
    };
    let presence = if effective.status.is_airgap_paused() {
        srx_kit::PresenceStatus::Away
    } else {
        srx_kit::PresenceStatus::Online
    };
    let avatar_html = crate::widgets::render_avatar_badge_html(
        "identity-avatar-badge",
        &srx_kit::AvatarBadgeModel::new(1, srx_id, presence).with_subtitle(&badge),
    );
    let identity_chip_html = crate::widgets::render_copyable_code_chip_html(
        "identity-code-chip",
        &srx_kit::CopyableCodeChipModel::new(1, "Identity ID", srx_id).with_masked(true),
    );
    format!(
        "<div class=\"card card-spacer\" id=\"srx-identity-detail\" data-readonly=\"true\">\
<h2>Sharbh Identity ({badge})</h2>\
{avatar_html}\
{identity_chip_html}\
<dl class=\"kv\">\
<dt>srx_id</dt><dd>{srx_id}</dd>\
<dt>pqc_xwing</dt><dd>{pqc_state}</dd>\
<dt>sync_posture</dt><dd>{sync_posture}</dd>\
<dt>vault_epochs</dt><dd>{vaults_html}</dd>\
{body_rows}\
</dl>\
</div>\n",
        badge = html_escape(&badge),
        srx_id = html_escape(srx_id),
        pqc_state = html_escape(pqc_state),
        sync_posture = html_escape(sync_posture),
    )
}

/// Renders Operator-only zero-JS identity controls (never shown on TV/kiosk/non-Operator views).
pub fn render_identity_operator_controls_html(
    egress: EgressTier,
    is_operator: bool,
    tok: &str,
    cur_dir_esc: &str,
    detail: &IdentityDetailView,
) -> String {
    if !is_operator || !detail.status.active || detail.kiosk_filtered {
        return String::new();
    }
    let tok_esc = html_escape(tok);
    let airgap_note = if egress == EgressTier::AirgapLocal {
        "<p class=\"alert-warn\">Airgap Local-Only: federation bind and remote vault sync stay disabled.</p>"
    } else {
        ""
    };
    let mut device_revoke_rows = String::new();
    for dev in &detail.devices {
        if dev.revoked
            || dev.node_id_hex.len() != 64
            || !dev.node_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let hex_esc = html_escape(&dev.node_id_hex);
        let label_esc = html_escape(&dev.device_label);
        device_revoke_rows.push_str(&format!(
            "<form method=\"post\" action=\"/workspace/daemon/identity/device/revoke\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"node_id_hex\" value=\"{hex_esc}\">\
<button type=\"submit\">Revoke {label_esc}</button>\
</form>"
        ));
    }
    let mut fed_revoke_rows = String::new();
    for fed in &detail.federation {
        if fed.revoked
            || fed.attestation_id_hex.len() != 64
            || !fed
                .attestation_id_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let hex_esc = html_escape(&fed.attestation_id_hex);
        let short_esc = html_escape(&fed.attestation_id_short);
        fed_revoke_rows.push_str(&format!(
            "<form method=\"post\" action=\"/workspace/daemon/identity/federation/revoke\" class=\"inline-form\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"attestation_id_hex\" value=\"{hex_esc}\">\
<button type=\"submit\">Revoke binding {short_esc}</button>\
</form>"
        ));
    }
    format!(
        "<div class=\"card card-spacer\" id=\"srx-identity-controls\">\
<h3>Identity Controls (Operator)</h3>\
{airgap_note}\
<form method=\"post\" action=\"/workspace/daemon/identity/device/add\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label>Node Hex (64): <input type=\"text\" name=\"node_id_hex\" maxlength=\"64\" required></label>\
<label>Label: <input type=\"text\" name=\"device_label\" maxlength=\"64\" required></label>\
<label>Surface: <select name=\"surface_kind\">\
<option value=\"desktop\">Desktop</option>\
<option value=\"mobile\">Mobile</option>\
<option value=\"tablet\">Tablet</option>\
<option value=\"cli\">CLI</option>\
<option value=\"tui\">TUI</option>\
<option value=\"web\">Web</option>\
<option value=\"tv\">TV</option>\
</select></label>\
<button type=\"submit\">Enroll Device</button>\
</form>\
<form method=\"post\" action=\"/workspace/daemon/identity/link-tv\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label>TV Code: <input type=\"text\" name=\"pairing_code\" maxlength=\"64\" required></label>\
<label>TV Label: <input type=\"text\" name=\"device_label\" maxlength=\"64\" required></label>\
<button type=\"submit\">Link Read-Only TV</button>\
</form>\
{device_revoke_rows}\
{fed_revoke_rows}\
</div>\n"
    )
}

fn format_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

/// Renders a zero-JS, XSS-escaped HTML card for projected A2A tasks, AG-UI events, and LSP diagnostics.
#[must_use]
pub fn render_protocol_events_card_html(state: &srx_proto::ProtocolSurfaceState) -> String {
    let mut out = String::from("<section class=\"card\" id=\"protocol-events\">\n");
    out.push_str(&format!(
        "<h3>Protocols (A2A: {}, AG-UI: {}, LSP: {})</h3>\n",
        state.a2a_tasks.len(),
        state.ag_ui_events.len(),
        state.lsp_diags.len()
    ));
    if state.a2a_tasks.is_empty() && state.ag_ui_events.is_empty() && state.lsp_diags.is_empty() {
        out.push_str("<p>No live protocol events.</p>\n</section>\n");
        return out;
    }
    if !state.a2a_tasks.is_empty() {
        out.push_str("<ul>\n");
        for task in &state.a2a_tasks {
            out.push_str(&format!(
                "<li><span class=\"badge\">UntrustedExternal</span> <strong>{}</strong> [{}] {}</li>\n",
                html_escape(&task.id),
                html_escape(task.status.as_label()),
                html_escape(&task.summary),
            ));
        }
        out.push_str("</ul>\n");
    }
    if !state.lsp_diags.is_empty() {
        out.push_str("<ul>\n");
        for diag in &state.lsp_diags {
            out.push_str(&format!(
                "<li><code>{}:{}:{}</code> (sev {}) {}</li>\n",
                html_escape(&diag.uri),
                diag.line,
                diag.character,
                diag.severity,
                html_escape(&diag.message),
            ));
        }
        out.push_str("</ul>\n");
    }
    {
        let mut log_model = srx_kit::LogStreamViewerModel::new(1, "Protocol Event Stream");
        let mut next_id = 1u64;
        for task in &state.a2a_tasks {
            log_model.push_entry(srx_kit::LogEntry::new(
                next_id,
                next_id,
                srx_kit::LogLevel::Info,
                "a2a",
                format!("{} [{}] {}", task.id, task.status.as_label(), task.summary),
            ));
            next_id = next_id.saturating_add(1);
        }
        for diag in &state.lsp_diags {
            let level = match diag.severity {
                1 => srx_kit::LogLevel::Error,
                2 => srx_kit::LogLevel::Warn,
                _ => srx_kit::LogLevel::Info,
            };
            log_model.push_entry(srx_kit::LogEntry::new(
                next_id,
                next_id,
                level,
                "lsp",
                format!(
                    "{}:{}:{} {}",
                    diag.uri, diag.line, diag.character, diag.message
                ),
            ));
            next_id = next_id.saturating_add(1);
        }
        out.push_str(&crate::widgets::render_log_stream_html(
            "protocol-event-log",
            &log_model,
            24,
        ));
    }
    out.push_str("</section>\n");
    out
}

/// Renders a zero-JS HTML card for [`srx_kit::PtcTraceViewModel`] (`v0.2.0`) with read-only posture.
///
/// Enforces `INV-SURF-10` pill-only output on TV kiosks and zero `<button>`/`<form>` controls
/// on read-only `WEB_SHARE_READONLY_V1` links.
#[must_use]
pub fn render_ptc_trace_card_html(view: &srx_kit::PtcTraceViewModel) -> String {
    render_ptc_trace_card_html_with_controls(view, None, "", false, None)
}

/// Renders a zero-JS HTML card for [`srx_kit::PtcTraceViewModel`] (`v0.2.0`), emitting
/// Operator-only `<form>` controls strictly for interactive authenticated Operator sessions.
///
/// Emits zero `<button>` and zero `<form>` elements on `WEB_SHARE_READONLY_V1`, non-Operator,
/// and `TvKiosk` (`INV-SURF-10`) views.
#[must_use]
pub fn render_ptc_trace_card_html_with_controls(
    view: &srx_kit::PtcTraceViewModel,
    session_token: Option<&str>,
    current_dir: &str,
    is_operator: bool,
    ptc_session_id: Option<srx_proto::SessionId>,
) -> String {
    if view.is_tv_readonly() {
        return format!(
            "<div class=\"card\" id=\"ptc-status-pill\" data-readonly=\"true\">\
<span class=\"badge\">{badge}</span>\
</div>\n",
            badge = html_escape(&view.status_pill.badge_text),
        );
    }
    let show_forms =
        is_operator && !view.read_only_share && !view.is_tv_readonly() && session_token.is_some();
    let dir_esc = html_escape(current_dir);
    let step_rows = if view.steps.is_empty() {
        "<ul><li>No host tool calls recorded.</li></ul>".to_owned()
    } else {
        let sections: Vec<srx_kit::AccordionSection> = view
            .steps
            .iter()
            .map(|step| {
                let state = if step.ok { "OK" } else { "ERR" };
                let title = format!(
                    "[{state}] #{} {} ({} B, {})",
                    step.index,
                    step.tool_name,
                    step.byte_len,
                    srx_kit::trust_rank_label(step.trust_rank),
                );
                let body = match step.span_preview.as_deref() {
                    Some(text) if step.span_truncated => format!("{text} [trunc]"),
                    Some(text) => text.to_owned(),
                    None => "Expand step to load span preview.".to_owned(),
                };
                srx_kit::AccordionSection::new(
                    u64::from(step.index) + 1,
                    title,
                    body,
                    step.expanded,
                )
            })
            .collect();
        let accordion = srx_kit::AccordionGroupModel::new(1, "PTC Trace Steps", sections, true);
        crate::widgets::render_accordion_group_html("ptc-trace-steps", &accordion)
    };
    let output_html = view
        .output_preview
        .as_deref()
        .map(|s| format!("<pre class=\"mono\">{}</pre>", html_escape(s)))
        .unwrap_or_default();
    let diag_html = view
        .diagnostic_summary
        .as_deref()
        .map(|s| format!("<p class=\"warn\">{}</p>", html_escape(s)))
        .unwrap_or_default();
    let share_badge = if view.read_only_share {
        "<span class=\"badge\">WEB_SHARE_READONLY_V1</span> "
    } else {
        ""
    };
    let approval_html = if view.read_only_share {
        String::new()
    } else if let Some(banner) = view.approval_banner.as_ref() {
        let rev_badge = if banner.non_reversible {
            " <span class=\"badge\">NON-REVERSIBLE</span>"
        } else {
            ""
        };
        let forms_html = if show_forms && let Some(tok) = session_token {
            let tok_esc = html_escape(tok);
            let ckpt_hex = format_hex_lower(&banner.checkpoint_id);
            let nonce_hex = format_hex_lower(&banner.approval_nonce);
            let resolved_sid = ptc_session_id.filter(|s| s.0 != [0u8; 16]).or_else(|| {
                view.rollback_action
                    .as_ref()
                    .map(|r| r.session_id)
                    .filter(|s| s.0 != [0u8; 16])
            });
            let sid_input = match resolved_sid {
                Some(sid) => format!(
                    "<input type=\"hidden\" name=\"session_id\" value=\"{}\">",
                    format_hex_lower(&sid.0)
                ),
                None => {
                    "<input type=\"text\" name=\"session_id\" placeholder=\"32-hex session_id\">"
                        .to_owned()
                }
            };
            format!(
                "<div class=\"btn-row\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/ptc/resume\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_esc}\">\
<input type=\"hidden\" name=\"checkpoint_id\" value=\"{ckpt_hex}\">\
<input type=\"hidden\" name=\"approval_nonce\" value=\"{nonce_hex}\">\
{sid_input}\
<input type=\"hidden\" name=\"decision\" value=\"approve\">\
<button class=\"btn btn-primary\" type=\"submit\">Allow</button>\
</form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/ptc/resume\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_esc}\">\
<input type=\"hidden\" name=\"checkpoint_id\" value=\"{ckpt_hex}\">\
<input type=\"hidden\" name=\"approval_nonce\" value=\"{nonce_hex}\">\
{sid_input}\
<input type=\"hidden\" name=\"decision\" value=\"deny\">\
<button class=\"btn\" type=\"submit\">Deny</button>\
</form>\
</div>"
            )
        } else {
            String::new()
        };
        format!(
            "<div class=\"card card-spacer\" id=\"ptc-approval-banner\">\
<h3>Pending Approval{rev_badge}</h3>\
<p><code>{tool}</code> on <code>{path}</code> (Origin: {origin})</p>\
<p>{reason}</p>\
<p class=\"muted\">{hint}</p>\
{forms_html}\
</div>\n",
            tool = html_escape(&banner.tool_name),
            path = html_escape(&banner.resource_path),
            origin = html_escape(srx_kit::trust_rank_label(banner.taint_rank)),
            reason = html_escape(&banner.reason),
            hint = html_escape(&banner.esc_micro_hint),
        )
    } else {
        String::new()
    };
    let rollback_html = if view.can_rollback() {
        view.rollback_action
            .as_ref()
            .map(|act| {
                let form_html = if show_forms && let Some(tok) = session_token {
                    let tok_esc = html_escape(tok);
                    let handle_json = serde_json::to_string(&act.handle).unwrap_or_default();
                    let handle_esc = html_escape(&handle_json);
                    format!(
                        "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/ptc/rollback\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"dir\" value=\"{dir_esc}\">\
<input type=\"hidden\" name=\"handle_json\" value=\"{handle_esc}\">\
<button class=\"btn\" type=\"submit\">{label}</button>\
</form>",
                        label = html_escape(&act.label),
                    )
                } else {
                    String::new()
                };
                format!(
                    "<p class=\"muted\" id=\"ptc-rollback-summary\">{label} ({count} paths)</p>{form_html}",
                    label = html_escape(&act.label),
                    count = act.paths.len(),
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    format!(
        "<div class=\"card card-spacer\" id=\"ptc-trace-card\" data-readonly=\"{readonly}\">\
<h2>{share_badge}Code Mode Trace</h2>\
<dl class=\"kv\">\
<dt>status</dt><dd><span class=\"badge\">{badge}</span></dd>\
<dt>wall_ms</dt><dd>{wall_ms}</dd>\
<dt>taint</dt><dd>{taint_in} -&gt; {taint_out}</dd>\
</dl>\
{step_rows}\
{output_html}{diag_html}{approval_html}{rollback_html}\
</div>\n",
        readonly = view.read_only_share,
        badge = html_escape(&view.status_pill.badge_text),
        wall_ms = view.wall_ms,
        taint_in = html_escape(srx_kit::trust_rank_label(view.taint_rank_in)),
        taint_out = html_escape(srx_kit::trust_rank_label(view.taint_rank_out)),
    )
}

/// Renders a read-only zero-JS Structured Output and Eval Gate card (`J13`).
pub fn render_eval_gate_card_html(egress: EgressTier, view: &srx_kit::EvalGateView) -> String {
    let verdict = if view.can_promote() {
        "PROMOTE READY"
    } else {
        "GATE BLOCKED"
    };
    let egress_label = match egress {
        EgressTier::AirgapLocal => "AirgapLocal",
        EgressTier::LanVpnMesh => "LanVpnMesh",
        EgressTier::InternetRelay => "InternetRelay",
    };
    let rows = if view.cases.is_empty() {
        "<li>No eval cases recorded (fail-closed).</li>".to_owned()
    } else {
        view.cases
            .iter()
            .map(|c| {
                let tag = if c.passed { "PASS" } else { "FAIL" };
                format!(
                    "<li><span class=\"badge\">{tag}</span> <code>{}</code> ({}) — {}</li>",
                    html_escape(&c.id),
                    html_escape(&c.schema_name),
                    html_escape(&c.detail),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let total = view.cases.len();
    let passed = view.cases.iter().filter(|c| c.passed).count();
    let pass_bps = passed
        .saturating_mul(usize::from(srx_kit::MAX_PROGRESS_BPS))
        .checked_div(total)
        .unwrap_or(0) as u16;
    let meter = srx_kit::ProgressMeterModel::new(1, "Eval Pass Rate", pass_bps)
        .with_status_tag(format!("{passed}/{total}"));
    let progress_html = crate::widgets::render_progress_meter_html("eval-gate-progress", &meter);
    let eval_alert = srx_kit::AlertBannerModel::new(
        1,
        if view.can_promote() {
            srx_kit::ToastSeverity::Pass
        } else {
            srx_kit::ToastSeverity::Warn
        },
        verdict,
        view.summary_badge(),
    );
    let eval_alert_html = crate::widgets::render_alert_banner_html("eval-gate-alert", &eval_alert);
    let eval_inspector = srx_kit::PropertyInspectorModel::new(
        1,
        "Eval Gate Properties",
        vec![
            srx_kit::PropertyEntry::new(1, "Gate", "egress", egress_label).with_read_only(true),
            srx_kit::PropertyEntry::new(2, "Gate", "verdict", verdict).with_read_only(true),
            srx_kit::PropertyEntry::new(3, "Gate", "grammar", &view.grammar_id)
                .with_read_only(true),
        ],
    );
    let eval_inspector_html =
        crate::widgets::render_property_inspector_html("eval-gate-inspector", &eval_inspector, 6);
    let failed = total.saturating_sub(passed);
    let eval_rating = srx_kit::RatingControlModel::new(
        1,
        "Gate Quality",
        5,
        if total > 0 && passed == total { 5 } else { 2 },
    )
    .with_read_only(true);
    let eval_rating_html =
        crate::widgets::render_rating_control_html("eval-gate-rating", &eval_rating);
    let eval_chart = srx_kit::MetricBarChartModel::new(
        1,
        "Gate Metrics",
        vec![
            srx_kit::ChartBar::new(1, "Pass", passed as u64, srx_kit::ToastSeverity::Pass),
            srx_kit::ChartBar::new(2, "Fail", failed as u64, srx_kit::ToastSeverity::Fail),
        ],
    )
    .with_max_value(total.max(1) as u64);
    let eval_chart_html =
        crate::widgets::render_metric_bar_chart_html("eval-gate-chart", &eval_chart);
    format!(
        "<div class=\"card card-spacer\" id=\"eval-gate-card\">\
<h2>Structured Output &amp; Eval Gate</h2>\
{eval_alert_html}\
<dl class=\"kv\">\
<dt>grammar</dt><dd><code>{grammar}</code></dd>\
<dt>digest</dt><dd><code>{digest}</code></dd>\
<dt>status</dt><dd><span class=\"badge\">{badge}</span></dd>\
<dt>verdict</dt><dd><strong>{verdict}</strong></dd>\
<dt>egress</dt><dd>{egress_label}</dd>\
</dl>\
{progress_html}\
{eval_rating_html}\
{eval_chart_html}\
{eval_inspector_html}\
<ul>{rows}</ul>\
</div>\n",
        grammar = html_escape(&view.grammar_id),
        digest = html_escape(&view.schema_digest_hex),
        badge = html_escape(&view.summary_badge()),
        progress_html = progress_html,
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
    if airgap_local {
        return String::new();
    }
    let Some(clean) = sanitize_active_proximity(proximity) else {
        return String::new();
    };
    let ttl_text = format!("TTL remaining: {}s", clean.ttl_remaining_secs);
    let spool_summary = if clean.transport_mode.is_some() {
        clean.dtn_spool_summary()
    } else {
        None
    };
    let spool_html = spool_summary
        .as_deref()
        .map(|s| format!("<p class=\"muted\"><code>{}</code></p>", html_escape(s)))
        .unwrap_or_default();
    let hostname = clean.hostname_exposure_warning;
    let power = clean.controller_power_disclosure;
    let fallback = clean.oversize_fallback_hint;
    let mut segments = vec![srx_kit::StatusSegment::new(
        1,
        srx_kit::PROXIMITY_BADGE_ACTIVE,
        srx_kit::ToastSeverity::Info,
    )];
    if let Some(ref s) = spool_summary {
        segments.push(srx_kit::StatusSegment::new(
            2,
            s.as_str(),
            srx_kit::ToastSeverity::Pass,
        ));
    }
    let status_bar = srx_kit::StatusToastBarModel::new(1, "Proximity Status", segments);
    let status_html =
        crate::widgets::render_status_toast_bar_html("proximity-status", &status_bar, 0, false);
    format!(
        "<div class=\"card card-spacer\">\
<h2>Proximity Mesh Disclosures ({badge})</h2>\
{status}\
{spool}\
<dl class=\"kv\">\
<dt>hostname_exposure</dt><dd>{hostname}</dd>\
<dt>controller_power</dt><dd>{power}</dd>\
<dt>session_ttl</dt><dd>{ttl}</dd>\
<dt>oversize_fallback</dt><dd><code>{fallback}</code></dd>\
</dl>\
</div>\n",
        badge = html_escape(srx_kit::PROXIMITY_BADGE_ACTIVE),
        status = status_html,
        spool = spool_html,
        hostname = html_escape(&hostname),
        power = html_escape(&power),
        ttl = html_escape(&ttl_text),
        fallback = html_escape(&fallback),
    )
}

/// Renders a zero-JS, strict-CSP optical `SyncFrontier` card, failing closed on invalid input.
pub fn render_optical_frontier_card_html(frontier: &OpticalFrontierSurfaceView) -> String {
    if frontier.validate().is_err() {
        return String::new();
    }
    let summary = frontier.summary_line();
    let frames = format!("{}/{}", frontier.frame_count, frontier.frame_count);
    let sig_status = if frontier.signature_verified {
        "SIG:VERIFIED"
    } else {
        "SIG:UNVERIFIED"
    };
    let airgap_status = if frontier.airgap_enforced {
        "AirgapLocal"
    } else {
        "Standard"
    };
    let status_bar = srx_kit::StatusToastBarModel::new(
        1,
        "Optical Frontier Status",
        vec![
            srx_kit::StatusSegment::new(
                1,
                sig_status,
                if frontier.signature_verified {
                    srx_kit::ToastSeverity::Pass
                } else {
                    srx_kit::ToastSeverity::Warn
                },
            ),
            srx_kit::StatusSegment::new(
                2,
                airgap_status,
                if frontier.airgap_enforced {
                    srx_kit::ToastSeverity::Warn
                } else {
                    srx_kit::ToastSeverity::Info
                },
            ),
        ],
    );
    let status_html = crate::widgets::render_status_toast_bar_html(
        "optical-frontier-status",
        &status_bar,
        0,
        false,
    );
    format!(
        "<section class=\"card optical-frontier-card\" data-surface=\"optical-frontier\" role=\"region\" aria-label=\"Optical SyncFrontier\">\
<h2>Optical SyncFrontier</h2>\
{status}\
<p class=\"muted\"><code>{summary}</code></p>\
<dl class=\"kv\">\
<dt>workspace_id</dt><dd><code>{ws}</code></dd>\
<dt>repo_head_short</dt><dd><code>{head}</code></dd>\
<dt>frames</dt><dd>{frames}</dd>\
<dt>signature</dt><dd>{sig}</dd>\
<dt>airgap</dt><dd>{airgap}</dd>\
<dt>transport</dt><dd>Zero-RF optical QR transfer (no radio emitted).</dd>\
</dl>\
</section>\n",
        status = status_html,
        summary = html_escape(&summary),
        ws = html_escape(&frontier.workspace_id),
        head = html_escape(&frontier.repo_head_short),
        frames = html_escape(&frames),
        sig = html_escape(sig_status),
        airgap = html_escape(airgap_status),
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
        &IdentityStatusView::inactive(),
        body,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellKind {
    Landing,
    Workspace,
}

struct ShellAppearance<'a> {
    theme_family: &'a str,
    theme_slug: &'a str,
    cvd_safe: bool,
    ui_density: UiDensity,
    morph_profile: &'a str,
    session_token: Option<&'a str>,
    dir: &'a str,
    active_view: &'a str,
}

impl Default for ShellAppearance<'static> {
    fn default() -> Self {
        Self {
            theme_family: "sharbh",
            theme_slug: CANONICAL_SURFACE_DEFAULTS.theme_slug,
            cvd_safe: false,
            ui_density: CANONICAL_SURFACE_DEFAULTS.density,
            morph_profile: "auto",
            session_token: None,
            dir: "",
            active_view: "threads",
        }
    }
}

fn page_shell_with_mesh_posture(
    title: &str,
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
    mesh: &MeshBannerState,
    identity: &IdentityStatusView,
    body: &str,
) -> String {
    render_shell(
        ShellKind::Landing,
        title,
        egress,
        airgap,
        proximity,
        mesh,
        identity,
        &ShellAppearance::default(),
        body,
    )
}

/// Renders the thirteen zero-JS Roam, supervision, and RFC navigation buttons when a paired `session_token`
/// input is active, or read-only GET links when unpaired.
pub(crate) fn render_operator_supervision_nav(token_input: &str) -> String {
    if token_input.is_empty() {
        "<a href=\"/roam\">Roam</a><a href=\"/browser\">Browser</a><a href=\"/spaces\">Spaces</a><a href=\"/frontier\">Frontier</a>".to_owned()
    } else {
        format!(
            "<form method=\"post\" action=\"/roam\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Roam</button></form>\
<form method=\"post\" action=\"/browser\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Browser</button></form>\
<form method=\"post\" action=\"/spaces\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Spaces</button></form>\
<form method=\"post\" action=\"/frontier\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Frontier</button></form>\
<form method=\"post\" action=\"/workspace\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Workbench</button></form>\
<form method=\"post\" action=\"/review\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Review</button></form>\
<form method=\"post\" action=\"/contracts\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Contracts</button></form>\
<form method=\"post\" action=\"/repro\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Repro</button></form>\
<form method=\"post\" action=\"/twin\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Twin</button></form>\
<form method=\"post\" action=\"/speculate\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Speculate</button></form>\
<form method=\"post\" action=\"/checkers\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Checkers</button></form>\
<form method=\"post\" action=\"/envelopes\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Envelopes</button></form>\
<form method=\"post\" action=\"/evolution\">{token_input}\
<button type=\"submit\" class=\"nav-btn\">Evolution</button></form>"
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn render_shell(
    kind: ShellKind,
    title: &str,
    egress: EgressTier,
    airgap: &AirgapSurfaceView,
    proximity: &ProximitySurfaceView,
    mesh: &MeshBannerState,
    identity: &IdentityStatusView,
    appearance: &ShellAppearance<'_>,
    body: &str,
) -> String {
    let effective_egress = if airgap.egress_tier == EgressTier::AirgapLocal {
        EgressTier::AirgapLocal
    } else {
        egress
    };
    let mut posture_badges = render_posture_badges_html(effective_egress, airgap, proximity);
    posture_badges.push_str(&render_mesh_status_badge_html(effective_egress, mesh));
    posture_badges.push_str(&render_identity_status_badge_html(
        effective_egress,
        identity,
    ));
    let fams = family_radios(appearance.theme_family);
    let brand_icon = render_icon_use("sharbh-mark", OpticalSize::Size16, "");
    let market_icon = render_icon_use("layers", OpticalSize::Size16, "");
    let tv_icon = render_icon_use("tv", OpticalSize::Size16, "");
    let d_compact = if appearance.ui_density == UiDensity::Compact {
        " checked"
    } else {
        ""
    };
    let d_normal = if appearance.ui_density == UiDensity::Normal {
        " checked"
    } else {
        ""
    };
    let d_comfortable = if appearance.ui_density == UiDensity::Comfortable {
        " checked"
    } else {
        ""
    };
    let morph_chk = |m: &str| {
        if appearance.morph_profile == m {
            " checked"
        } else {
            ""
        }
    };
    let cvd_chk = if appearance.cvd_safe { " checked" } else { "" };
    let (mode_auto_chk, mode_day_chk, mode_night_chk) = if kind == ShellKind::Workspace {
        let slug_norm = appearance.theme_slug.trim();
        let is_auto_family = slug_norm.eq_ignore_ascii_case("system")
            || srx_icons::theme::ThemeFamily::from_slug(slug_norm).is_some();
        if is_auto_family {
            (" checked", "", "")
        } else {
            let (theme_ref, _) = validate_theme_slug(appearance.theme_slug).unwrap_or((
                srx_icons::community::ThemeRef::Builtin(ThemeId::SharbhDark),
                "sharbh-dark",
            ));
            match theme_ref.polarity() {
                ThemePolarity::Light => ("", " checked", ""),
                ThemePolarity::Dark => ("", "", " checked"),
            }
        }
    } else {
        (" checked", "", "")
    };
    let theme_link = if kind == ShellKind::Workspace {
        let href = theme_css_href(appearance.theme_slug, appearance.cvd_safe);
        format!("<link rel=\"stylesheet\" href=\"{href}\">\n")
    } else {
        String::new()
    };
    let primary_nav = if kind == ShellKind::Workspace {
        let token_input = appearance
            .session_token
            .map(|tok| {
                format!(
                    "<input type=\"hidden\" name=\"session_token\" value=\"{}\">",
                    html_escape(tok)
                )
            })
            .unwrap_or_default();
        let supervision_nav = render_operator_supervision_nav(&token_input);
        format!(
            "<nav class=\"nav-primary\" aria-label=\"Workspace navigation\">\
{supervision_nav}\
<a href=\"/marketplace\">{market_icon}Marketplace</a>\
<a href=\"/delta\">Delta</a>\
<a href=\"/?mode=tv\">{tv_icon}TV</a>\
</nav>"
        )
    } else {
        format!(
            "<nav class=\"nav-primary\" aria-label=\"Primary\">\
<a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">Website</a>\
<a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Hub</a>\
<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>\
<a href=\"/browser\">Browser</a>\
<a href=\"/spaces\">Spaces</a>\
<a href=\"/frontier\">Frontier</a>\
<a href=\"/marketplace\">{market_icon}Marketplace</a>\
<a href=\"/delta\">Delta</a>\
<a href=\"/?mode=tv\">{tv_icon}TV</a>\
</nav>"
        )
    };
    let morph_controls = if let Some(tok) = appearance.session_token {
        format!(
            "<form method=\"post\" action=\"/workspace/appearance\">\
<input type=\"hidden\" name=\"session_token\" value=\"{}\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<input type=\"hidden\" name=\"active_view\" value=\"{}\">\
<div class=\"morph-auto-row\"><button type=\"submit\" name=\"morph_profile\" value=\"auto\" class=\"morph-opt morph-auto-pill\">Auto</button><span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></div>\
<div class=\"morph-seg\">\
<button type=\"submit\" name=\"morph_profile\" value=\"f0\" class=\"morph-opt\">F0</button>\
<button type=\"submit\" name=\"morph_profile\" value=\"f1\" class=\"morph-opt\">F1</button>\
<button type=\"submit\" name=\"morph_profile\" value=\"f2\" class=\"morph-opt\">F2</button>\
<button type=\"submit\" name=\"morph_profile\" value=\"f3\" class=\"morph-opt\">F3</button>\
<button type=\"submit\" name=\"morph_profile\" value=\"f4\" class=\"morph-opt\">F4</button>\
<button type=\"submit\" name=\"morph_profile\" value=\"f5\" class=\"morph-opt\">F5</button>\
</div></form>",
            html_escape(tok),
            html_escape(appearance.dir),
            html_escape(appearance.active_view),
        )
    } else {
        "<div class=\"morph-auto-row\"><label class=\"morph-opt morph-auto-pill\" for=\"morph-auto\">Auto</label><span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></div>\
<div class=\"morph-seg\">\
<label class=\"morph-opt\" for=\"morph-f0\">F0</label>\
<label class=\"morph-opt\" for=\"morph-f1\">F1</label>\
<label class=\"morph-opt\" for=\"morph-f2\">F2</label>\
<label class=\"morph-opt\" for=\"morph-f3\">F3</label>\
<label class=\"morph-opt\" for=\"morph-f4\">F4</label>\
<label class=\"morph-opt\" for=\"morph-f5\">F5</label>\
</div>"
            .to_owned()
    };
    let (chrome_radios, header_chrome_attr, main_chrome_attr, chrome_pop_controls, footer_html) =
        if kind == ShellKind::Workspace {
            (
                "<input class=\"sr-only\" type=\"radio\" name=\"srx-chrome\" id=\"chrome-canvas\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-chrome\" id=\"chrome-quiet\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-chrome\" id=\"chrome-pinned\">\n",
                " data-chrome-surface=\"top\"",
                " data-chrome-posture=\"canvas\"",
                "<div class=\"morph-pop-hd\"><span>Chrome Posture</span><span>Pure Canvas</span></div>\
<div class=\"morph-seg\" role=\"group\" aria-label=\"Chrome posture\">\
<label class=\"morph-opt\" for=\"chrome-canvas\">Canvas</label>\
<label class=\"morph-opt\" for=\"chrome-quiet\">Quiet</label>\
<label class=\"morph-opt\" for=\"chrome-pinned\">Pinned</label>\
</div>",
                "<footer class=\"footer srx-canvas-footer\" data-chrome-surface=\"status\">Sharbh Web &middot; Apache-2.0 &middot; 0 Cookies &middot; 0 Web Storage &middot; 0 B JS</footer>\n",
            )
        } else {
            (
                "",
                "",
                "",
                "",
                "<footer class=\"site-footer\"><div class=\"footer-cols\">\
<div class=\"footer-col\"><h4>Sharbh</h4><ul><li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">sharbh.dev</a></li><li><a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">hub.sharbh.dev</a></li><li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">market.sharbh.dev</a></li><li><a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">app.sharbh.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Shulni</h4><ul><li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev</a></li><li><a href=\"https://shulni.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.shulni.dev/\" rel=\"noopener noreferrer\">hub.shulni.dev</a></li><li><a href=\"https://market.shulni.dev/\" rel=\"noopener noreferrer\">market.shulni.dev</a></li><li><a href=\"https://app.shulni.dev/\" rel=\"noopener noreferrer\">app.shulni.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Prangri</h4><ul><li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev</a></li><li><a href=\"https://prangri.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li><li><a href=\"https://hub.prangri.dev/\" rel=\"noopener noreferrer\">hub.prangri.dev</a></li><li><a href=\"https://market.prangri.dev/\" rel=\"noopener noreferrer\">market.prangri.dev</a></li><li><a href=\"https://app.prangri.dev/\" rel=\"noopener noreferrer\">app.prangri.dev</a></li></ul></div>\
<div class=\"footer-col\"><h4>Workspace</h4><ul><li><a href=\"/marketplace\">Local Marketplace</a></li><li><a href=\"/delta\">Delta Provenance</a></li><li><a href=\"/?mode=tv\">TV Wallboard</a></li><li><a href=\"https://github.com/Tantrh/sharbh\" rel=\"noopener noreferrer\">GitHub Source</a></li></ul></div>\
</div><div class=\"footer-bottom\"><div class=\"footer-inner\"><span>Origin-isolated workspace (app.sharbh.dev / loopback srx web serve) &middot; Apache-2.0 License</span><span>0 Cookies &middot; 0 Web Storage &middot; 0 B JS</span></div></div></footer>\n",
            )
        };
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"light dark\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"#180C10\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"#FFF3F7\">\n\
<title>{} — Sharbh Web</title>\n\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\n\
{theme_link}</head>\n\
<body>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-auto\"{mode_auto_chk}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-day\"{mode_day_chk}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-mode\" id=\"mode-night\"{mode_night_chk}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-compact\"{d_compact}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-normal\"{d_normal}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-density\" id=\"density-comfortable\"{d_comfortable}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-auto\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f0\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f1\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f2\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f3\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f4\"{}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-morph\" id=\"morph-f5\"{}>\n\
<input class=\"sr-only\" type=\"checkbox\" id=\"cvd-safe\"{cvd_chk}>\n\
{chrome_radios}{fams}\n\
<header class=\"site-header\"{header_chrome_attr}><div class=\"header-inner\">\n\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">{brand_icon}</span>SHARBH WEB <span class=\"badge badge-ok\">COOP/COEP</span>{}</a>\n\
{primary_nav}\n\
<div class=\"pills\">\
<button class=\"badge morph-trigger\" type=\"button\" popovertarget=\"srx-morph-pop\" aria-label=\"Morph visual fidelity\">FX <span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></button>\
<div id=\"srx-morph-pop\" class=\"morph-pop\" popover=\"auto\" role=\"group\" aria-label=\"Morph visual fidelity\">\
<div class=\"morph-pop-hd\"><span>Visual Fidelity</span><span>0 B JS</span></div>\
{morph_controls}\
{chrome_pop_controls}\
<p class=\"morph-cap-box\">\
<span class=\"morph-cap morph-cap--auto\">Auto follows system motion, contrast, and display capabilities. Zone-0 safety badges stay opaque.</span>\
<span class=\"morph-cap morph-cap--f0\">F0 Plain uses monospace wireframe, 0 px dashed borders, and zero motion. Zone-0 stays opaque.</span>\
<span class=\"morph-cap morph-cap--f1\">F1 Solid keeps flat opaque panels with 2 px corners. Zone-0 stays opaque.</span>\
<span class=\"morph-cap morph-cap--f2\">F2 Flat disables shadows and glass blur for sharp contrast. Zone-0 stays opaque.</span>\
<span class=\"morph-cap morph-cap--f3\">F3 Balanced adds soft depth shadows and short transitions. Zone-0 stays opaque.</span>\
<span class=\"morph-cap morph-cap--f4\">F4 Layered adds Display-P3 accents and frosted surface layers. Zone-0 stays opaque.</span>\
<span class=\"morph-cap morph-cap--f5\">F5 Optical unlocks specular highlights, Dual Kawase blur, and radiant aura. Zone-0 stays opaque.</span>\
</p>\
</div>\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"mode-day\">Day</label>\
<label class=\"mode-opt\" for=\"mode-auto\">Auto</label>\
<label class=\"mode-opt\" for=\"mode-night\">Night</label>\
</div>\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette\">CVD</label>\
</div>\n\
</div></header>\n\
<main class=\"wrap\" data-srx-render-fallback=\"canvas2d-dom\"{main_chrome_attr}>{body}</main>\n\
{footer_html}</body>\n\
</html>\n",
        html_escape(title),
        morph_chk("auto"),
        morph_chk("f0"),
        morph_chk("f1"),
        morph_chk("f2"),
        morph_chk("f3"),
        morph_chk("f4"),
        morph_chk("f5"),
        posture_badges,
    )
}

/// Maximum durable chat sessions rendered in the `GET /workspace` session rail.
pub const MAX_WORKBENCH_SESSIONS: usize = 64;
/// Maximum transcript nodes rendered in the `GET /workspace` chat pane.
pub const MAX_WORKBENCH_NODES: usize = 64;

/// View model rendered by the zero-JS Antigravity-style `GET /workspace` SSR workbench.
pub struct WorkbenchPageModel<'a> {
    pub egress: EgressTier,
    pub session: &'a WebSessionSummary,
    pub workspace_label: &'a str,
    pub chat_sessions: &'a [srx_proto::ChatSessionRecord],
    pub active_session_id: &'a str,
    pub nodes: &'a [srx_proto::ChatNodeRecord],
    pub notice: Option<(&'a str, &'a str)>,
}

fn encode_workbench_query_param(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if srx_proto::is_invisible_or_control(ch) {
            continue;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

const MAX_CHAT_MD_LINES: usize = 256;

fn fence_lang_to_highlight_path(lang: &str) -> &'static str {
    let token = lang
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match token.as_str() {
        "rs" | "rust" => "snippet.rs",
        "sn" | "shulni" => "snippet.sn",
        "toml" => "snippet.toml",
        "yaml" | "yml" => "snippet.yaml",
        "json" | "jsonl" => "snippet.json",
        "md" | "markdown" => "snippet.md",
        "cedar" => "snippet.cedar",
        "sh" | "bash" | "zsh" | "shell" => "snippet.sh",
        _ => "snippet.txt",
    }
}

fn render_inline_code_html(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find('`') {
        out.push_str(&html_escape(&rest[..open]));
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('`') {
            out.push_str("<code>");
            out.push_str(&html_escape(&after_open[..close]));
            out.push_str("</code>");
            rest = &after_open[close + 1..];
        } else {
            out.push_str(&html_escape(&rest[open..]));
            return out;
        }
    }
    out.push_str(&html_escape(rest));
    out
}

fn flush_chat_md_code_fence(out: &mut String, lang: &str, lines: &[String]) {
    let path = fence_lang_to_highlight_path(lang);
    out.push_str("<pre class=\"code-pre\"><code>");
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&crate::highlight::highlight_line(path, line));
    }
    out.push_str("</code></pre>");
}

/// Renders bounded, sanitized assistant Markdown as zero-JS, zero-inline-style HTML.
pub fn render_chat_markdown_html(raw: &str) -> String {
    let clean = sanitize_terminal_output(raw);
    let mut out = String::new();
    let mut in_fence = false;
    let mut fence_lang = String::new();
    let mut fence_lines: Vec<String> = Vec::new();
    let mut in_list = false;
    let mut truncated = false;

    for (idx, line) in clean.lines().enumerate() {
        if idx >= MAX_CHAT_MD_LINES {
            truncated = true;
            break;
        }
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if in_list {
                out.push_str("</ul>");
                in_list = false;
            }
            if in_fence {
                flush_chat_md_code_fence(&mut out, &fence_lang, &fence_lines);
                fence_lang.clear();
                fence_lines.clear();
                in_fence = false;
            } else {
                fence_lang = rest.trim().to_owned();
                in_fence = true;
            }
            continue;
        }
        if in_fence {
            fence_lines.push(line.to_owned());
            continue;
        }
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            if !in_list {
                out.push_str("<ul>");
                in_list = true;
            }
            out.push_str("<li>");
            out.push_str(&render_inline_code_html(item));
            out.push_str("</li>");
            continue;
        }
        if in_list {
            out.push_str("</ul>");
            in_list = false;
        }
        if trimmed.is_empty() {
            continue;
        }
        if let Some(heading) = trimmed.strip_prefix("### ") {
            out.push_str("<h4>");
            out.push_str(&render_inline_code_html(heading));
            out.push_str("</h4>");
        } else if let Some(heading) = trimmed
            .strip_prefix("## ")
            .or_else(|| trimmed.strip_prefix("# "))
        {
            out.push_str("<h3>");
            out.push_str(&render_inline_code_html(heading));
            out.push_str("</h3>");
        } else if let Some(quote) = trimmed.strip_prefix("> ") {
            out.push_str("<blockquote><p class=\"chat-text\">");
            out.push_str(&render_inline_code_html(quote));
            out.push_str("</p></blockquote>");
        } else {
            out.push_str("<p class=\"chat-text\">");
            out.push_str(&render_inline_code_html(line));
            out.push_str("</p>");
        }
    }
    if in_list {
        out.push_str("</ul>");
    }
    if in_fence {
        flush_chat_md_code_fence(&mut out, &fence_lang, &fence_lines);
    }
    if truncated {
        out.push_str("<p class=\"chat-text\">… (truncated)</p>");
    }
    if out.is_empty() {
        return "<div class=\"srx-prose\"><p class=\"chat-text\"></p></div>".to_owned();
    }
    format!("<div class=\"srx-prose\">{out}</div>")
}

/// Renders the minimalist two-pane zero-JS SSR workbench (`GET /workspace`).
pub fn render_workspace_workbench_page(model: &WorkbenchPageModel<'_>) -> String {
    let is_operator = model.session.role == "Operator";
    let notice_html = match model.notice {
        Some((cls, msg)) => format!(
            "<div class=\"alert {}\"><strong>{}</strong></div>\n",
            html_escape(cls),
            html_escape(&sanitize_terminal_output(msg))
        ),
        None => String::new(),
    };
    let tok_esc = html_escape(&model.session.session_token);
    let active_esc = html_escape(model.active_session_id);
    let sse_href = if model.active_session_id.is_empty() {
        "/api/v1/chat/stream?follow=1".to_owned()
    } else {
        format!(
            "/api/v1/chat/stream?session_id={}&follow=1",
            encode_workbench_query_param(model.active_session_id)
        )
    };
    let sse_href_esc = html_escape(&sse_href);
    let mut session_items = String::new();
    for rec in model.chat_sessions.iter().take(MAX_WORKBENCH_SESSIONS) {
        let sid_esc = html_escape(&encode_workbench_query_param(&rec.session_id));
        let label = if rec.title.trim().is_empty() {
            rec.session_id.as_str()
        } else {
            rec.title.as_str()
        };
        let label_esc = html_escape(&sanitize_terminal_output(label));
        let mode_esc = html_escape(&rec.agent_mode);
        let active_cls = if rec.session_id == model.active_session_id {
            " file-row file-row--dir"
        } else {
            " file-row"
        };
        session_items.push_str(&format!(
            "<a class=\"{active_cls}\" href=\"/workspace?session_id={sid_esc}\"><span>{label_esc}</span><span class=\"file-size\">{mode_esc}</span></a>\n"
        ));
    }
    if session_items.is_empty() {
        session_items.push_str("<div class=\"term-empty\">No durable chat sessions yet.</div>\n");
    }
    // The composer sends its mode with each message, so start with the mode of the open chat.
    let chat_mode = model
        .chat_sessions
        .iter()
        .find(|rec| rec.session_id == model.active_session_id)
        .map_or("Build", |rec| rec.agent_mode.as_str());
    let mode_opts: String = [
        ("Build", "Build"),
        ("Plan", "Plan (/plan)"),
        ("General", "General (/fast)"),
        ("Explore", "Explore"),
    ]
    .iter()
    .map(|(mode, label)| {
        let sel = if *mode == chat_mode { " selected" } else { "" };
        format!("<option value=\"{mode}\"{sel}>{label}</option>")
    })
    .collect();

    let mut transcript_html = String::new();
    let skip = model.nodes.len().saturating_sub(MAX_WORKBENCH_NODES);
    for node in model.nodes.iter().skip(skip) {
        let role_lower = node.role.trim().to_ascii_lowercase();
        let (card_cls, badge_cls, role_label) = match role_lower.as_str() {
            "user" => (
                "card card-spacer card-hi",
                "badge badge-ok",
                "User".to_owned(),
            ),
            "assistant" => (
                "card card-spacer",
                "badge badge-info",
                "Assistant".to_owned(),
            ),
            "tool" => ("card card-spacer", "badge badge-warn", "Tool".to_owned()),
            _ => ("card card-spacer", "badge", html_escape(&node.role)),
        };
        let taint_badge = if node.tainted {
            " <span class=\"badge badge-warn\">tainted</span>"
        } else {
            ""
        };
        let model_badge = match node.model_id.as_deref() {
            Some(m) if !m.trim().is_empty() => {
                format!(" <span class=\"badge\">{}</span>", html_escape(m))
            }
            _ => String::new(),
        };
        let thinking_html = match node
            .reasoning
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
        {
            Some(reasoning) => format!(
                "<details><summary>Thinking</summary><p class=\"chat-text\">{}</p></details>",
                html_escape(&sanitize_terminal_output(reasoning))
            ),
            None => String::new(),
        };
        let body_html = if role_lower == "assistant" {
            render_chat_markdown_html(&node.content)
        } else {
            format!(
                "<p class=\"chat-text\">{}</p>",
                html_escape(&sanitize_terminal_output(&node.content))
            )
        };
        transcript_html.push_str(&format!(
            "<article class=\"{card_cls}\"><div class=\"pills\"><span class=\"{badge_cls}\">{role_label}</span>{model_badge}{taint_badge}</div>{thinking_html}{body_html}</article>\n"
        ));
    }
    if transcript_html.is_empty() {
        transcript_html.push_str(
            "<div class=\"term-empty\">Send a message below or use /plan, /fast, /btw, or /&lt;skill&gt;.</div>\n",
        );
    }

    let mode_toggle_html = if is_operator && !model.active_session_id.is_empty() {
        let build_cls = if chat_mode.eq_ignore_ascii_case("Plan") {
            "btn"
        } else {
            "btn btn-primary"
        };
        let plan_cls = if chat_mode.eq_ignore_ascii_case("Plan") {
            "btn btn-primary"
        } else {
            "btn"
        };
        format!(
            "<form class=\"vp-inline-form\" method=\"post\" action=\"/workspace/daemon/chat/update\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{active_esc}\">\
<button class=\"{build_cls}\" type=\"submit\" name=\"agent_mode\" value=\"Build\">Build</button>\
<button class=\"{plan_cls}\" type=\"submit\" name=\"agent_mode\" value=\"Plan\">Plan</button>\
</form>"
        )
    } else {
        String::new()
    };

    let hidden_sid_html = if model.active_session_id.is_empty() {
        String::new()
    } else {
        format!("<input type=\"hidden\" name=\"session_id\" value=\"{active_esc}\">")
    };

    let new_session_html = if is_operator {
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok_esc}\">\
<button class=\"btn btn-primary\" type=\"submit\">New Session</button>\
</form>"
        )
    } else {
        String::new()
    };

    let composer_html = if is_operator {
        format!(
            "<p>Supports <code>/plan</code>, <code>/fast</code>, <code>/btw</code>, and workspace <code>/&lt;skill&gt;</code> commands.</p>\
<form method=\"post\" action=\"/workspace\">\
{hidden_sid_html}\
<div class=\"row\">\
<div>\
<label class=\"field-lbl\" for=\"wb-agent-mode\">Mode</label>\
<select id=\"wb-agent-mode\" name=\"agent_mode\">{mode_opts}</select>\
</div>\
<div>\
<label class=\"field-lbl\" for=\"wb-delivery\">Delivery</label>\
<select id=\"wb-delivery\" name=\"delivery\">\
<option value=\"steer\">Steer</option>\
<option value=\"queue\">Queue</option>\
</select>\
</div>\
</div>\
<label class=\"field-lbl\" for=\"wb-prompt\">Prompt</label>\
<textarea id=\"wb-prompt\" name=\"prompt\" placeholder=\"/plan, /fast, /btw, /&lt;skill&gt;, or message...\" required></textarea>\
<div class=\"btn-row\">\
<button class=\"btn btn-primary\" type=\"submit\">Send Prompt</button>\
<a class=\"btn\" href=\"{sse_href_esc}\">Follow Stream</a>\
</div>\
</form>"
        )
    } else {
        "<p class=\"notice\">Read-only session: chat mutations are disabled.</p>".to_owned()
    };

    let body = format!(
        "<section class=\"ws-topbar\">\
<div class=\"ws-topbar-left\">\
<h1>{}</h1>\
<div class=\"pills\">\
<span class=\"badge badge-ok\">Zero-JS SSR</span>\
<span class=\"badge\">Role: {}</span>\
<span class=\"badge\">Egress: {:?}</span>\
</div>\
</div>\
<nav class=\"nav-primary\" aria-label=\"Workspace tools\">\
<a href=\"/review\">Review</a>\
<a href=\"/contracts\">Contracts</a>\
<a href=\"/repro\">Repro</a>\
<a href=\"/twin\">Twin</a>\
<a href=\"/speculate\">Speculate</a>\
<a href=\"/checkers\">Checkers</a>\
<a href=\"/envelopes\">Envelopes</a>\
<a href=\"/evolution\">Evolution</a>\
<a href=\"/browser\">Browser</a>\
<a href=\"/spaces\">Spaces</a>\
<a href=\"/frontier\">Frontier</a>\
<a href=\"/delta\">Delta</a>\
<a href=\"/\">Pairing</a>\
</nav>\
</section>\n\
{notice_html}\
<div class=\"ws-grid\">\
<aside class=\"card\" aria-label=\"Sessions\">\
<h2>Sessions</h2>\
{new_session_html}\
<div class=\"file-list\">\n{session_items}</div>\
</aside>\
<section class=\"ws-main-col\" aria-label=\"Chat workbench\">\
<div class=\"card\">\
<div class=\"pills\"><h2>Transcript</h2>{mode_toggle_html}<a class=\"badge\" href=\"{sse_href_esc}\">Live SSE Feed</a></div>\
{transcript_html}\
</div>\
<div class=\"card card-hi\">\
<h2>Composer</h2>\
{composer_html}\
</div>\
</section>\
</div>\n",
        html_escape(model.workspace_label),
        html_escape(&model.session.role),
        model.egress,
    );
    let airgap = AirgapSurfaceView::from_posture(model.egress, HostRadioAdvisory::Partial);
    let proximity = ProximitySurfaceView::disabled();
    let appearance = ShellAppearance {
        session_token: is_operator.then_some(model.session.session_token.as_str()),
        ..ShellAppearance::default()
    };
    render_shell(
        ShellKind::Workspace,
        "Workspace",
        model.egress,
        &airgap,
        &proximity,
        &MeshBannerState::disabled(),
        &IdentityStatusView::inactive(),
        &appearance,
        &body,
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

    let pairing_pin_html = crate::widgets::render_pin_code_input_html(
        "pairing-pin-input",
        &srx_kit::PinCodeInputModel::new(1, "Pairing PIN", 6).with_masked(true),
    );
    let body = format!(
        "<section class=\"hero-pair\">\
<span class=\"badge badge-ok\">{ic_shield_ok}Zero-JS ADE &middot; Strict CSP</span>\
<h1>Sharbh Web Console</h1>\
<p>Inspect code, review diffs, orchestrate worktrees, and run live shell sessions from an origin-isolated browser workbench.</p>\
{pairing_pin_html}\
<div class=\"pills\">\
<span class=\"badge\">COOP: same-origin</span>\
<span class=\"badge\">COEP: require-corp</span>\
<span class=\"badge\">connect-src 'self'</span>\
<span class=\"badge\">Relays: {relay_count}</span>\
</div>\
<div class=\"btn-row\"><a class=\"btn\" href=\"/workspace\">Open Workspace</a></div>\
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
    let val_esc = html_escape(val);
    format!("<option value=\"{val_esc}\"{sel}>{val_esc}</option>")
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
            "<tr class=\"{cls}\"><td class=\"code-ln\">{}</td><td class=\"diff-sig\">{sig}</td><td class=\"code-txt\">{}</td></tr>",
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
            rows.push_str("<tr class=\"diff-ctx\"><td class=\"code-ln\">0</td><td class=\"diff-sig\"> </td><td class=\"code-txt\">Clean worktree (no diff).</td></tr>");
        }
        let trunc_badge = if wd.truncated || lines_truncated {
            " <span class=\"badge badge-warn\">Truncated</span>"
        } else {
            ""
        };
        let crumbs = {
            let segs = vec![
                srx_kit::CrumbSegment::new(1, "worktrees"),
                srx_kit::CrumbSegment::new(2, wd.worktree_id.as_str()),
            ];
            let model = srx_kit::CrumbTrailModel::new(1, "Worktree Diff Path", segs);
            crate::widgets::render_crumb_trail_html("worktree-diff-crumbs", &model, 72)
        };
        return format!(
            "<div class=\"card-spacer\"><h4>Worktree Diff: <code>{}</code>{trunc_badge}</h4>{crumbs}\
<div class=\"code-view\"><table class=\"code-table\">{rows}</table></div></div>",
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
                "<div class=\"diff-section diff-section--high\"><div class=\"diff-section-head\"><span><span class=\"badge badge-bad\">[HIGH]</span> <code>{path_esc}</code></span><span class=\"badge\">{line_count} lines</span></div><div class=\"code-view\"><table class=\"code-table\">{rows}</table></div></div>"
            )),
            DiffHunkRisk::Normal => body_html.push_str(&format!(
                "<div class=\"diff-section\"><div class=\"diff-section-head\"><code>{path_esc}</code><span class=\"badge\">{line_count} lines</span></div><div class=\"code-view\"><table class=\"code-table\">{rows}</table></div></div>"
            )),
            DiffHunkRisk::Boilerplate => body_html.push_str(&format!(
                "<details class=\"diff-fold\"><summary><span><span class=\"badge\">[AUTO-FOLD]</span> <code>{path_esc}</code></span><span class=\"badge\">{line_count} lines</span></summary><div class=\"code-view\"><table class=\"code-table\">{rows}</table></div></details>"
            )),
        }
    }

    let trunc_badge = if wd.truncated || lines_truncated {
        " <span class=\"badge badge-warn\">Truncated</span>"
    } else {
        ""
    };
    let crumbs = {
        let mut segs = vec![
            srx_kit::CrumbSegment::new(1, "worktrees"),
            srx_kit::CrumbSegment::new(2, wd.worktree_id.as_str()),
        ];
        if let Some(first) = sections.first() {
            for (idx, part) in first.path.split('/').filter(|p| !p.is_empty()).enumerate() {
                segs.push(srx_kit::CrumbSegment::new((idx + 3) as u64, part));
            }
        }
        let model = srx_kit::CrumbTrailModel::new(1, "Worktree Diff Path", segs);
        crate::widgets::render_crumb_trail_html("worktree-diff-crumbs", &model, 72)
    };
    format!(
        "<div class=\"card-spacer\"><h4>Worktree Diff: <code>{}</code>{trunc_badge}</h4>{crumbs}{summary}{body_html}</div>",
        html_escape(&wd.worktree_id),
    )
}

/// Renders the authenticated interactive workspace with minimal centered thread boot (`#morph-f2`, `Normal` density).
pub fn render_workspace_page(view: &WorkspaceView<'_>) -> String {
    render_workspace_page_for_view(view, "threads")
}

/// Renders the interactive workspace page with an optional zero-JS Code Mode trace card.
pub fn render_workspace_page_with_ptc_trace(
    view: &WorkspaceView<'_>,
    ptc_trace: Option<&srx_kit::PtcTraceViewModel>,
) -> String {
    let html = render_workspace_page(view);
    let Some(trace) = ptc_trace else {
        return html;
    };
    let card = render_ptc_trace_card_html_with_controls(
        trace,
        Some(&view.session.session_token),
        view.current_dir,
        view.session.role == "Operator",
        None,
    );
    if let Some(pos) = html.rfind("</main>") {
        let mut out = String::with_capacity(html.len() + card.len());
        out.push_str(&html[..pos]);
        out.push_str(&card);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{html}{card}")
    }
}

/// Renders the interactive workspace page with a sanitized, XSS-escaped protocol events card.
pub fn render_workspace_page_with_protocols(
    view: &WorkspaceView<'_>,
    state: &srx_proto::ProtocolSurfaceState,
) -> String {
    let html = render_workspace_page(view);
    let clean = srx_proto::ProtocolSurfaceState::sanitized_from(state.clone());
    let card = render_protocol_events_card_html(&clean);
    if let Some(pos) = html.rfind("</main>") {
        let mut out = String::with_capacity(html.len() + card.len());
        out.push_str(&html[..pos]);
        out.push_str(&card);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{html}{card}")
    }
}

/// Renders a strictly read-only 10-foot TV protocol summary badge (empty when no entries exist).
#[must_use]
pub fn render_tv_protocol_badge_html(state: &srx_proto::ProtocolSurfaceState) -> String {
    if state.a2a_tasks.is_empty() && state.ag_ui_events.is_empty() && state.lsp_diags.is_empty() {
        return String::new();
    }
    let clean = srx_proto::ProtocolSurfaceState::sanitized_from(state.clone());
    format!(
        "<div class=\"badge\" id=\"tv-protocol-badge\">Protocols: A2A {} · AG-UI {} · LSP {}</div>",
        clean.a2a_tasks.len(),
        clean.ag_ui_events.len(),
        clean.lsp_diags.len()
    )
}

/// Renders the read-only 10-foot TV wallboard with a strictly read-only PTC status pill.
pub fn render_tv_wallboard_with_ptc_trace(
    view: &TvWallboardView<'_>,
    ptc_trace: Option<&srx_kit::PtcTraceViewModel>,
) -> String {
    let html = render_tv_wallboard(view);
    let Some(trace) = ptc_trace else {
        return html;
    };
    let pill_html = if trace.is_tv_readonly() {
        render_ptc_trace_card_html(trace)
    } else {
        format!(
            "<div class=\"card\" id=\"ptc-status-pill\" data-readonly=\"true\">\
<span class=\"badge\">{badge} · Read-only TV</span>\
</div>\n",
            badge = html_escape(&trace.status_pill.badge_text),
        )
    };
    if let Some(pos) = html.rfind("</main>") {
        let mut out = String::with_capacity(html.len() + pill_html.len());
        out.push_str(&html[..pos]);
        out.push_str(&pill_html);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{html}{pill_html}")
    }
}

/// Renders the authenticated interactive workspace with the specified active tab checked.
pub fn render_workspace_page_for_view(view: &WorkspaceView<'_>, active_view: &str) -> String {
    let active_view = match active_view {
        "workbench" | "threads" | "workflows" | "diff" | "control" | "plugins" | "settings"
        | "all" => active_view,
        _ => "threads",
    };
    let tok = html_escape(&view.session.session_token);
    let cur_dir_esc = html_escape(view.current_dir);

    let notice_html = match view.notice {
        Some((cls, msg)) => format!(
            "<div class=\"alert {}\"><strong>{}</strong></div>\n",
            html_escape(cls),
            html_escape(msg)
        ),
        None => String::new(),
    };

    let explorer_open = if !view.search_query.is_empty()
        || !view.search_hits.is_empty()
        || view.open_file.is_some()
        || !view.current_dir.is_empty()
    {
        " open"
    } else {
        ""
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
                "<div class=\"alert {}\">\
<strong>{label}</strong> — {}<br>\
<small>Verdict: <code>{:?}</code> · Reason: {} · Policies: <code>{}</code></small>\
</div>\n",
                html_escape(cls),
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
    } else {
        let root_label = if view.current_dir.is_empty() {
            "workspace"
        } else {
            view.current_dir
        };
        let mut nodes = vec![srx_kit::TreeNodeModel::branch(1, None, 0, root_label, true)];
        for (idx, entry) in view.entries.iter().take(32).enumerate() {
            let node = if entry.is_dir {
                srx_kit::TreeNodeModel::branch((idx + 2) as u64, Some(0), 1, &entry.name, false)
            } else {
                srx_kit::TreeNodeModel::leaf((idx + 2) as u64, Some(0), 1, &entry.name)
            };
            nodes.push(node);
        }
        let tree = srx_kit::TreeViewModel::new(1, "Workspace Files", nodes);
        file_rows.push_str(&format!(
            "<details class=\"card-spacer\"><summary>Tree View</summary>{}</details>",
            crate::widgets::render_tree_view_html("workspace-file-tree", &tree),
        ));
    }

    let code_panel = match view.open_file {
        Some(fv) if fv.is_binary => {
            let open_ic = render_file_icon_use(&fv.rel_path, false, OpticalSize::Size20);
            if let Some(ms) = &fv.media_summary {
                let dims = match ms.dimensions {
                    Some((w, h)) => format!(" · {w}x{h} px"),
                    None => String::new(),
                };
                let cap_badge = if ms.within_cap {
                    "<span class=\"badge badge-ok\">&lt;= 10 MiB</span>"
                } else {
                    "<span class=\"badge badge-warn\">&gt; 10 MiB cap</span>"
                };
                let is_pdf = ms.format.eq_ignore_ascii_case("PDF");
                let is_svg = fv.rel_path.to_ascii_lowercase().ends_with(".svg");
                let preview = if ms.is_raster && ms.within_cap {
                    format!(
                        "<figure class=\"media-preview\"><img class=\"srx-media-thumb\" src=\"/api/v1/media/blob?path={}\" loading=\"lazy\" alt=\"{}\"></figure>",
                        html_escape(&fv.rel_path),
                        html_escape(&fv.rel_path),
                    )
                } else {
                    "<p class=\"badge\">Metadata-only handoff (zero JS/WASM viewer).</p>".to_owned()
                };
                let worker_form = if view.session.role == "Operator"
                    && (ms.is_raster || is_pdf || is_svg)
                {
                    let page_input = if is_pdf {
                        "<input type=\"number\" name=\"page\" value=\"1\" min=\"1\" max=\"4097\" aria-label=\"PDF page\">"
                    } else {
                        ""
                    };
                    format!(
                        "<form method=\"post\" action=\"/workspace/daemon/media/preview\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"rel_path\" value=\"{}\">\
{page_input}<button class=\"btn\" type=\"submit\">Render via Worker</button></form>",
                        html_escape(&fv.rel_path),
                    )
                } else {
                    String::new()
                };
                format!(
                    "<h2>{open_ic}{} <span class=\"badge\">{}</span> {cap_badge} <span class=\"badge\">nosniff · sandbox</span></h2>\
<p class=\"badge\">{} B{dims}</p>{preview}{worker_form}",
                    html_escape(&fv.rel_path),
                    html_escape(&ms.format),
                    fv.size_bytes
                )
            } else {
                let notice = binary_file_preview_notice(&fv.rel_path, fv.size_bytes);
                format!(
                    "<h2>{open_ic}{}</h2><p class=\"badge badge-warn\">{}</p>",
                    html_escape(&fv.rel_path),
                    html_escape(&notice)
                )
            }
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
            let svg_badge = if fv.rel_path.to_ascii_lowercase().ends_with(".svg") {
                " <span class=\"badge badge-warn\">SVG source only — inline render disabled</span>"
            } else {
                ""
            };
            format!(
                "<h2>{open_ic}{} <span class=\"badge badge-ok\">Cedar ReadFile</span>{svg_badge}{trunc_badge}</h2>\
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
        let thread_ref = ap
            .thread_id
            .as_deref()
            .or(ap.session_id.as_deref())
            .unwrap_or("unbound");
        let digest_ref = ap.action_digest.as_deref().unwrap_or("none");
        let risk_badge = match ap.action_risk.as_deref() {
            Some(risk) => {
                let lower = risk.trim().to_ascii_lowercase();
                let cls = if matches!(
                    lower.as_str(),
                    "non-reversible" | "non_reversible" | "nonreversible" | "destructive"
                ) {
                    "badge badge-warn"
                } else {
                    "badge"
                };
                format!(" <span class=\"{cls}\">{}</span>", html_escape(risk))
            }
            None => String::new(),
        };
        approval_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{} · {} · thread={} · digest={}</span><span class=\"plan-title\">{}{risk_badge}</span></span>{controls}</div>",
            html_escape(&ap.id),
            html_escape(&ap.scope),
            html_escape(thread_ref),
            html_escape(digest_ref),
            html_escape(&ap.title),
        ));
    }
    if approval_rows.is_empty() {
        approval_rows.push_str("<p class=\"badge\">No approvals queued.</p>");
    }
    let orca_runs_count = view.daemon.runs.len();
    let orca_wt_count = view.daemon.worktrees.len();
    let orca_tasks_count = view.daemon.tasks.len();
    let orca_workers_count = view.daemon.dispatches.len();
    let orca_open_gates_count = view
        .daemon
        .gates
        .iter()
        .filter(|g| g.status == GateStatus::Open)
        .count();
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
        } else if is_operator && run.status == "stopped" {
            format!(
                "<div class=\"pills\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/run\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"run_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"active\">\
<button class=\"btn btn-primary\" type=\"submit\">Resume</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/run\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"run_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"completed\">\
<button class=\"btn\" type=\"submit\">Complete</button></form>\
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
<label class=\"badge\"><input type=\"checkbox\" name=\"cow_seed\" value=\"1\" checked> CoW</label>\
<button class=\"btn btn-primary\" type=\"submit\">Create Worktree</button></form>"
        )
    } else {
        String::new()
    };
    let orca_controls_html = if is_operator {
        format!(
            "<details class=\"card-spacer\"><summary>Orca Orchestration Controls</summary>\
<div class=\"grid grid-2 card-spacer\">\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/task/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Create Task</label>\
<input class=\"input\" type=\"text\" name=\"run_id\" placeholder=\"run_id\" required>\
<input class=\"input\" type=\"text\" name=\"title\" placeholder=\"task title\" required>\
<input class=\"input\" type=\"text\" name=\"spec\" placeholder=\"spec\">\
<button class=\"btn\" type=\"submit\">Add Task</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/task/update\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Update Task Status</label>\
<input class=\"input\" type=\"text\" name=\"task_id\" placeholder=\"task_id\" required>\
<select class=\"input\" name=\"status\">\
<option value=\"pending\">pending</option>\
<option value=\"ready\">ready</option>\
<option value=\"completed\">completed</option>\
<option value=\"failed\">failed</option>\
<option value=\"blocked\">blocked</option>\
</select>\
<input class=\"input\" type=\"text\" name=\"note\" placeholder=\"note (optional)\">\
<button class=\"btn\" type=\"submit\">Update Task</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worker/start\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Start Worker</label>\
<input class=\"input\" type=\"text\" name=\"run_id\" placeholder=\"run_id\" required>\
<input class=\"input\" type=\"text\" name=\"task_id\" placeholder=\"task_id\" required>\
<input class=\"input\" type=\"text\" name=\"agent\" placeholder=\"agent (claude)\" required>\
<input class=\"input\" type=\"text\" name=\"target_server\" placeholder=\"--on server (optional)\">\
<input class=\"input\" type=\"text\" name=\"inject_prompt\" placeholder=\"--inject prompt (optional)\">\
<button class=\"btn btn-primary\" type=\"submit\">Start Worker</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/inbox/send\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Send Mailbox Message</label>\
<input class=\"input\" type=\"text\" name=\"run_id\" placeholder=\"run_id\" required>\
<input class=\"input\" type=\"text\" name=\"recipient\" placeholder=\"@all, @idle, @worktree:id\" required>\
<input class=\"input\" type=\"text\" name=\"body\" placeholder=\"message body\" required>\
<button class=\"btn\" type=\"submit\">Send</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/gate/create\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Create Decision Gate</label>\
<input class=\"input\" type=\"text\" name=\"run_id\" placeholder=\"run_id\" required>\
<input class=\"input\" type=\"text\" name=\"question\" placeholder=\"decision question\" required>\
<input class=\"input\" type=\"text\" name=\"options\" placeholder=\"approve,reject\">\
<button class=\"btn\" type=\"submit\">Create Gate</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worker/done\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<label class=\"field-lbl\">Settle Worker</label>\
<input class=\"input\" type=\"text\" name=\"task_id\" placeholder=\"task_id\" required>\
<input class=\"input\" type=\"text\" name=\"dispatch_id\" placeholder=\"dispatch_id\" required>\
<select class=\"input\" name=\"outcome\">\
<option value=\"completed\">completed</option>\
<option value=\"failed\">failed</option>\
<option value=\"blocked\">blocked</option>\
</select>\
<input class=\"input\" type=\"text\" name=\"summary\" placeholder=\"settlement summary (optional)\">\
<button class=\"btn\" type=\"submit\">Settle Worker</button></form>\
</div></details>"
        )
    } else {
        String::new()
    };
    let mark_read_checkbox = if is_operator {
        "<label class=\"badge\"><input type=\"checkbox\" name=\"mark_read\" value=\"1\"> Mark read</label>"
    } else {
        ""
    };
    let orca_mailbox_reader_html = format!(
        "<details class=\"card-spacer\"><summary>Orca Mailbox Reader</summary>\
<form class=\"btn-row card-spacer\" method=\"post\" action=\"/workspace/daemon/inbox/check\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input class=\"input\" type=\"text\" name=\"run_id\" placeholder=\"run_id\" required>\
<input class=\"input\" type=\"text\" name=\"recipient\" value=\"@all\" placeholder=\"@all, @idle, @worktree:id\" required>\
{mark_read_checkbox}\
<button class=\"btn\" type=\"submit\">Check Inbox</button></form>\
<form class=\"btn-row card-spacer\" method=\"post\" action=\"/workspace/orca/preview\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Preview orca.yaml (passive)</button></form></details>"
    );
    let mut task_rows = String::new();
    for task in &view.daemon.tasks {
        let note_suffix = task
            .note
            .as_deref()
            .filter(|n| !n.is_empty())
            .map(|n| format!(" · {}", html_escape(n)))
            .unwrap_or_default();
        let status_label = task.status.as_str();
        let controls = if is_operator && task.status != OrchTaskStatus::Completed {
            let mut btns = String::new();
            if matches!(
                task.status,
                OrchTaskStatus::Ready | OrchTaskStatus::Blocked | OrchTaskStatus::Failed
            ) {
                btns.push_str(&format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worker/start\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"run_id\" value=\"{}\">\
<input type=\"hidden\" name=\"task_id\" value=\"{}\">\
<input type=\"hidden\" name=\"agent\" value=\"claude\">\
<button class=\"btn btn-primary\" type=\"submit\">Run</button></form>",
                    html_escape(&task.run_id),
                    html_escape(&task.id),
                ));
            }
            btns.push_str(&format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/task/update\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"task_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"completed\">\
<button class=\"btn\" type=\"submit\">Complete</button></form>",
                html_escape(&task.id),
            ));
            if task.status != OrchTaskStatus::Blocked {
                btns.push_str(&format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/task/update\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"task_id\" value=\"{}\">\
<input type=\"hidden\" name=\"status\" value=\"blocked\">\
<button class=\"btn\" type=\"submit\">Block</button></form>",
                    html_escape(&task.id),
                ));
            }
            format!("<div class=\"pills\"><span class=\"badge\">{status_label}</span>{btns}</div>")
        } else {
            format!("<span class=\"badge\">{status_label}{note_suffix}</span>")
        };
        task_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{}</span></span>{controls}</div>",
            html_escape(&task.id),
            html_escape(&task.title),
        ));
    }
    if task_rows.is_empty() {
        task_rows.push_str("<p class=\"badge\">No orchestration tasks.</p>");
    }
    let mut worker_rows = String::new();
    for disp in &view.daemon.dispatches {
        let summary_suffix = disp
            .summary
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!(" · {}", html_escape(s)))
            .unwrap_or_default();
        let status_esc = html_escape(&disp.status);
        let controls = if is_operator && disp.status == "dispatched" {
            let btns = format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worker/done\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"task_id\" value=\"{}\">\
<input type=\"hidden\" name=\"dispatch_id\" value=\"{}\">\
<input type=\"hidden\" name=\"outcome\" value=\"completed\">\
<input type=\"hidden\" name=\"summary\" value=\"settled\">\
<button class=\"btn\" type=\"submit\">Complete</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/worker/done\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"task_id\" value=\"{}\">\
<input type=\"hidden\" name=\"dispatch_id\" value=\"{}\">\
<input type=\"hidden\" name=\"outcome\" value=\"failed\">\
<input type=\"hidden\" name=\"summary\" value=\"failed\">\
<button class=\"btn\" type=\"submit\">Fail</button></form>",
                html_escape(&disp.task_id),
                html_escape(&disp.dispatch_id),
                html_escape(&disp.task_id),
                html_escape(&disp.dispatch_id),
            );
            format!("<div class=\"pills\"><span class=\"badge\">{status_esc}</span>{btns}</div>")
        } else {
            format!("<span class=\"badge\">{status_esc}{summary_suffix}</span>")
        };
        worker_rows.push_str(&format!(
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}</span><span class=\"plan-title\">{} · task {}</span></span>{controls}</div>",
            html_escape(&disp.dispatch_id),
            html_escape(&disp.agent),
            html_escape(&disp.task_id),
        ));
    }
    if worker_rows.is_empty() {
        worker_rows.push_str("<p class=\"badge\">No worker dispatches.</p>");
    }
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
    let mut ade_summary_html = render_antigravity_workbench_html(
        view.daemon,
        &tok,
        &cur_dir_esc,
        is_operator,
        ade_model,
        ade_breaker,
        ade_preset,
    );
    if let Some(snap) = view.browser_snapshot {
        ade_summary_html.push_str(&render_browser_snapshot_ssr_html(
            snap,
            &tok,
            &cur_dir_esc,
            is_operator,
        ));
    }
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
    let total_pending_approvals =
        pending_approvals.saturating_add(view.daemon.pending_device_approvals);
    let mut zone0_pin_reasons = 0u8;
    let mut zone0_parts: Vec<String> = Vec::new();
    if total_pending_approvals > 0 {
        zone0_pin_reasons |= srx_kit::Zone0PinReason::SafetyCapsulePending.bit();
        zone0_parts.push(format!(
            "SafetyCapsule: {total_pending_approvals} pending approval(s)"
        ));
    }
    if matches!(view.egress, EgressTier::InternetRelay) {
        zone0_pin_reasons |= srx_kit::Zone0PinReason::CloudEgressActive.bit();
        zone0_parts.push("Cloud Egress Active (InternetRelay)".to_owned());
    }
    let zone0_label = zone0_parts.join(" · ");
    let chrome_policy = resolve_web_chrome_policy(
        Some(srx_kit::ChromePosture::Canvas),
        false,
        zone0_pin_reasons,
        view.session.cvd_safe,
        false,
    );
    let zone0_banner_html = render_web_canvas_zone0_banner(&chrome_policy, &zone0_label);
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
    let quota_pill_html = render_quota_pill_html(view.daemon, false);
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

    let v_chk = |name: &str| {
        if active_view == name { " checked" } else { "" }
    };
    let sys_sel = if view.session.theme_slug.eq_ignore_ascii_case("system") {
        " selected"
    } else {
        ""
    };
    let mut theme_opts = format!(
        "<option value=\"system\"{sys_sel}>System (Auto)</option><optgroup label=\"Sharbh Trinity\">"
    );
    for id in ThemeId::ALL {
        let slug = id.slug();
        let sel = if slug == view.session.theme_slug {
            " selected"
        } else {
            ""
        };
        theme_opts.push_str(&format!("<option value=\"{slug}\"{sel}>{slug}</option>"));
    }
    theme_opts.push_str("</optgroup><optgroup label=\"Community Open Source\">");
    for cid in srx_icons::community::CommunityThemeId::ALL {
        let slug = cid.slug();
        let name = cid.display_name();
        let sel = if slug == view.session.theme_slug {
            " selected"
        } else {
            ""
        };
        theme_opts.push_str(&format!("<option value=\"{slug}\"{sel}>{name}</option>"));
    }
    theme_opts.push_str("</optgroup>");
    let mut density_opts = String::new();
    for d in UiDensity::ALL {
        let name = d.as_str();
        let sel = if d == view.session.ui_density {
            " selected"
        } else {
            ""
        };
        density_opts.push_str(&format!("<option value=\"{name}\"{sel}>{name}</option>"));
    }
    let mut morph_opts = String::new();
    for m in ["auto", "f0", "f1", "f2", "f3", "f4"] {
        let sel = if m == view.session.morph_profile {
            " selected"
        } else {
            ""
        };
        morph_opts.push_str(&format!("<option value=\"{m}\"{sel}>{m}</option>"));
    }
    let cvd_checked = if view.session.cvd_safe {
        " checked"
    } else {
        ""
    };
    let diff_summary = if view.diff_view.is_some() {
        "Active file diff loaded."
    } else if let Some(wd) = view.worktree_diff {
        if wd.truncated {
            "Worktree diff loaded (truncated)."
        } else {
            "Worktree diff loaded."
        }
    } else {
        "No active diff selected."
    };
    let live_pty_count = view.daemon.sessions.iter().filter(|s| s.alive).count();
    let active_theme_esc = html_escape(&view.session.theme_slug);
    let active_density_lbl = view.session.ui_density.as_str();
    let active_morph_esc = html_escape(&view.session.morph_profile);
    let effective_egress = if view.daemon.airgap_view.egress_tier == EgressTier::AirgapLocal {
        EgressTier::AirgapLocal
    } else {
        view.egress
    };
    let body = format!(
        "<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-workbench\"{vwb}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-threads\"{vth}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-workflows\"{vwf}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-diff\"{vdf}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-control\"{vct}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-plugins\"{vpl}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-settings\"{vst}>\n\
<input class=\"sr-only\" type=\"radio\" name=\"srx-view\" id=\"view-all\"{val}>\n\
<a class=\"skip-link\" href=\"#ws-main\">Skip to workspace</a>\n\
{zone0_banner_html}\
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
{quota_pill_html}\
{safe_mode_badge}\
{approval_beacon_html}\
</div>\
</div>\
<div class=\"ws-topbar-actions\">\
<label class=\"btn\" for=\"view-threads\">Thread</label>\
<label class=\"btn\" for=\"view-workbench\">IDE</label>\
<button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-diffs\">Diffs</button>\
<button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-term\">Terminal ({live_pty_count})</button>\
<button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-inspector\">Inspector</button>\
<details class=\"srx-canvas-disclosure\"><summary class=\"btn\" aria-label=\"Chrome posture\">Canvas</summary><div class=\"ws-kbd-pop\"><div class=\"morph-seg\" role=\"group\" aria-label=\"Chrome posture\"><label class=\"morph-opt\" for=\"chrome-canvas\">Canvas</label><label class=\"morph-opt\" for=\"chrome-quiet\">Quiet</label><label class=\"morph-opt\" for=\"chrome-pinned\">Pinned</label></div></div></details>\
<details class=\"ws-kbd-drawer ws-tools-drawer\"><summary class=\"btn\" aria-label=\"Internal tools\">Tools (7)</summary><div class=\"ws-kbd-pop ws-tools-pop\"><a class=\"btn\" href=\"/ide\">Open File</a><label class=\"btn\" for=\"view-diff\">Review</label><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-term\">Terminal ({live_pty_count})</button><label class=\"btn\" for=\"view-workflows\">Browser</label><label class=\"btn\" for=\"view-workbench\">Media</label><label class=\"btn\" for=\"view-plugins\">Plugins ({plugin_count})</label><label class=\"btn\" for=\"view-control\">Background Tasks</label></div></details>\
<details class=\"ws-kbd-drawer\"><summary class=\"btn\" aria-label=\"Keyboard shortcuts\">Keys</summary><div class=\"ws-kbd-pop\"><dl class=\"kv\"><dt><kbd class=\"dx-kbd\">Alt+1</kbd></dt><dd>Workbench</dd><dt><kbd class=\"dx-kbd\">Alt+2</kbd></dt><dd>Threads</dd><dt><kbd class=\"dx-kbd\">Alt+3</kbd></dt><dd>Workflows</dd><dt><kbd class=\"dx-kbd\">Alt+4</kbd></dt><dd>Diff &amp; Policy</dd><dt><kbd class=\"dx-kbd\">Alt+5</kbd></dt><dd>Control</dd><dt><kbd class=\"dx-kbd\">Alt+6</kbd></dt><dd>Plugins</dd><dt><kbd class=\"dx-kbd\">Alt+7</kbd></dt><dd>Settings</dd><dt><kbd class=\"dx-kbd\">Alt+0</kbd></dt><dd>All Views</dd></dl></div></details>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/browse\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Refresh</button></form>\
<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><button class=\"btn btn-danger\" type=\"submit\">Zeroize &amp; Log Out</button></form>\
<form method=\"post\" action=\"/workspace/revoke-all\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><button class=\"btn\" type=\"submit\">Revoke All Sessions</button></form>\
</div>\
</section>\n\
<div id=\"srx-pop-diffs\" class=\"ws-pop\" popover=\"auto\" role=\"dialog\" aria-label=\"Diff summary\">\
<h3>Diff Summary</h3>\
<p>{diff_summary}</p>\
<div class=\"pills\"><label class=\"btn\" for=\"view-diff\">Open Diff View</label><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-diffs\" popovertargetaction=\"hide\">Close</button></div>\
</div>\n\
<div id=\"srx-pop-term\" class=\"ws-pop\" popover=\"auto\" role=\"dialog\" aria-label=\"Terminal summary\">\
<h3>Terminal Sessions</h3>\
<p>Live PTY sessions: {live_pty_count}</p>\
<div class=\"pills\"><label class=\"btn\" for=\"view-workbench\">Open Workbench</label><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-term\" popovertargetaction=\"hide\">Close</button></div>\
</div>\n\
<div id=\"srx-pop-inspector\" class=\"ws-pop\" popover=\"auto\" role=\"dialog\" aria-label=\"Session inspector\">\
<h3>Session Inspector</h3>\
<dl class=\"kv\">\
<dt>workspace</dt><dd>{ws_label_esc}</dd>\
<dt>dir</dt><dd>{dir_esc}</dd>\
<dt>theme</dt><dd>{active_theme_esc}</dd>\
<dt>density</dt><dd>{active_density_lbl}</dd>\
<dt>morph</dt><dd>{active_morph_esc}</dd>\
</dl>\
<div class=\"pills\"><label class=\"btn\" for=\"view-settings\">Open Settings</label><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-inspector\" popovertargetaction=\"hide\">Close</button></div>\
</div>\n\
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
<details class=\"card ws-collapse\"{explorer_open}>\
<summary>{ic_explorer}Explorer <span class=\"badge\">{dir_esc}</span></summary>\
<form class=\"search-wrap\" method=\"post\" action=\"/workspace/search\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"search-form\">\
<input type=\"text\" name=\"query\" aria-label=\"Search workspace\" value=\"{search_q_esc}\" placeholder=\"Search workspace...\">\
<button class=\"btn\" type=\"submit\">Search</button>\
</div>\
<label class=\"scope-chk\"><input type=\"checkbox\" name=\"scope_dir\" value=\"1\"{scope_chk}> Scope to current folder ({scope_esc})</label>\
</form>\
{search_hits_html}\
<div class=\"file-list\">{file_rows}</div>\
</details>\n\
<div class=\"ws-main-col\">\
{terminal_deck_html}\
<div class=\"card card-hi\">{code_panel}</div>\
</div>\n\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"threads\">\n\
<div class=\"ws-thread-shell\">\
<div class=\"card\">\
<div class=\"ws-thread-bar\">\
<h2>{ic_tab_th}Threads <span class=\"badge\">{t3_count}</span> <span class=\"badge\">Pending device approvals: {t3_pending}</span></h2>\
<div class=\"pills\"><label class=\"btn\" for=\"view-workbench\">Switch to IDE</label><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-diffs\">Diffs</button><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-term\">Terminal</button><button class=\"btn\" type=\"button\" popovertarget=\"srx-pop-inspector\">Inspector</button></div>\
</div>\
{t3_hub_html}\
</div>\
</div>\n\
</section>\n\
<section class=\"ws-view\" data-view=\"workflows\">\n\
{plan_html}\
<div class=\"card card-spacer\">\
<h2>{ic_worktree}Worktrees, Runs &amp; Swarm {daemon_badge}</h2>\
<p>{daemon_status_esc}</p>\
<div class=\"card-meta\">\
<span class=\"badge\">Orca Parity</span> \
<span class=\"badge\">Runs: {orca_runs_count}</span> \
<span class=\"badge\">Worktrees: {orca_wt_count}</span> \
<span class=\"badge\">Tasks: {orca_tasks_count}</span> \
<span class=\"badge\">Workers: {orca_workers_count}</span> \
<span class=\"badge\">Open Gates: {orca_open_gates_count}</span> \
<span class=\"badge\">0 B JS · No Storage</span>\
</div>\
<p class=\"muted\">CLI: <code>srx worktree create &lt;slug&gt; --cow</code> · <code>srx worker start --on &lt;server&gt; --inject &quot;&lt;prompt&gt;&quot;</code> · Selectors: <code>@all</code>, <code>@idle</code>, <code>@worktree:&lt;id&gt;</code> · Passive import: <code>srx import orca</code></p>\
<div class=\"grid grid-2\">\
<div><h3>{ic_play}Runs</h3>{create_run_form}<div class=\"audit-list\">{run_rows}</div></div>\
<div><h3>{ic_worktree}Worktrees</h3>{create_wt_form}<div class=\"audit-list\">{wt_rows}</div></div>\
</div>\
{orca_controls_html}\
{orca_mailbox_reader_html}\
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
<div><h3>{ic_play}Orca Tasks</h3><div class=\"audit-list\">{task_rows}</div></div>\n\
<div><h3>{ic_play}Orca Workers</h3><div class=\"audit-list\">{worker_rows}</div></div>\n\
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
<p>Session-persisted Trinity themes with zero JavaScript, zero cookies, and zero Web Storage.</p>\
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
<label class=\"density-pill\" for=\"density-normal\">Normal</label>\
<label class=\"density-pill\" for=\"density-comfortable\">Comfortable</label>\
</div>\
</div>\
{fbar}\
<form class=\"card-spacer\" method=\"post\" action=\"/workspace/appearance\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"active_view\" value=\"settings\">\
<input type=\"hidden\" name=\"appearance_form\" value=\"1\">\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"appearance_theme_slug\">Theme</label><select id=\"appearance_theme_slug\" name=\"theme_slug\">{theme_opts}</select></div>\
<div><label class=\"field-lbl\" for=\"appearance_ui_density\">Density</label><select id=\"appearance_ui_density\" name=\"ui_density\">{density_opts}</select></div>\
<div><label class=\"field-lbl\" for=\"appearance_morph_profile\">Morph</label><select id=\"appearance_morph_profile\" name=\"morph_profile\">{morph_opts}</select></div>\
</div>\
<div class=\"check-row\">\
<label><input type=\"checkbox\" name=\"cvd_safe\" value=\"1\"{cvd_checked}> Colorblind-safe (CVD) palette</label>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Save Appearance</button></div>\
</form>\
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
<dt>theme_slug</dt><dd>{active_theme_esc}</dd>\
<dt>ui_density</dt><dd>{active_density_lbl}</dd>\
<dt>morph_profile</dt><dd>{active_morph_esc}</dd>\
<dt>storage_secrets</dt><dd>0 (cookies=0, web_storage=0, js=0B)</dd>\
<dt>active_sessions</dt><dd>{active_sessions}</dd>\
</dl>\
</div>\n\
{proximity_disclosure_html}\
{mesh_status_html}\
{identity_detail_html}\
{identity_controls_html}\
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
        vwb = v_chk("workbench"),
        vth = v_chk("threads"),
        vwf = v_chk("workflows"),
        vdf = v_chk("diff"),
        vct = v_chk("control"),
        vpl = v_chk("plugins"),
        vst = v_chk("settings"),
        val = v_chk("all"),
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
            effective_egress,
            &view.daemon.airgap_view,
            &view.daemon.proximity_view,
        ),
        mesh_status_html = render_mesh_status_card_html(effective_egress, &view.daemon.mesh_banner),
        identity_detail_html = render_identity_detail_card_html(
            effective_egress,
            view.session.role == "KioskViewer" || view.session.role == "Kiosk",
            &view.daemon.identity_detail,
        ),
        identity_controls_html = render_identity_operator_controls_html(
            effective_egress,
            is_operator,
            &tok,
            &cur_dir_esc,
            &view.daemon.identity_detail,
        ),
    );
    let is_kiosk = view.session.role == "KioskViewer" || view.session.role == "Kiosk";
    let header_identity = if is_kiosk {
        view.daemon.identity_view.for_kiosk()
    } else {
        view.daemon.identity_view.clone()
    };
    let appearance = ShellAppearance {
        theme_family: &view.session.theme_family,
        theme_slug: &view.session.theme_slug,
        cvd_safe: view.session.cvd_safe,
        ui_density: view.session.ui_density,
        morph_profile: &view.session.morph_profile,
        session_token: Some(&view.session.session_token),
        dir: view.current_dir,
        active_view,
    };
    render_shell(
        ShellKind::Workspace,
        "Workspace",
        view.egress,
        &view.daemon.airgap_view,
        &view.daemon.proximity_view,
        &view.daemon.mesh_banner,
        &header_identity,
        &appearance,
        &body,
    )
}

/// Renders a compact read-only Outliner agenda KPI badge for TV wallboards.
pub fn render_tv_agenda_badge_html(open_tasks: Option<u32>) -> String {
    match open_tasks {
        Some(n) => format!("<span class=\"badge badge-ok\">{n} tasks · read-only</span>"),
        None => "<span class=\"badge badge-warn\">Graph Dormant</span>".to_owned(),
    }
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
    let quota_tv_pill_html = render_quota_pill_html(view.daemon, true);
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
    let bg_tasks_kpi = active_runs.saturating_add(live_ptys);
    let status_rows = format!(
        "<div class=\"tv-card-row\"><span>Daemon</span><span class=\"badge badge-info\">{daemon_status_text}</span></div>\
<div class=\"tv-card-row\"><span>Thread Hub</span><span class=\"tv-key\">{thread_count}</span></div>\
{thread_rows}\
<div class=\"tv-card-row\"><span>Background Tasks</span><span class=\"tv-key\">{bg_tasks_kpi}</span></div>\
<div class=\"tv-card-row\"><span>Safe Area (5%)</span><span class=\"tv-key\">{}x{}</span></div>\
<div class=\"tv-card-row\"><span>OLED Shift</span><span class=\"tv-key\">{oled_dx},{oled_dy} px</span></div>\
<div class=\"tv-card-row\"><span>Active Tile</span><span class=\"tv-key\">Tile {active_tile}</span></div>",
        safe_rect.width, safe_rect.height,
    );
    let effective_egress = if view.daemon.airgap_view.egress_tier == EgressTier::AirgapLocal {
        EgressTier::AirgapLocal
    } else {
        view.egress
    };
    let mut posture_badges = render_posture_badges_html(
        effective_egress,
        &view.daemon.airgap_view,
        &view.daemon.proximity_view,
    );
    posture_badges.push_str(&render_mesh_status_badge_html(
        effective_egress,
        &view.daemon.mesh_banner,
    ));
    let tv_identity_view = view.daemon.identity_view.for_kiosk();
    posture_badges.push_str(&render_identity_status_badge_html(
        effective_egress,
        &tv_identity_view,
    ));
    posture_badges.push_str(&render_tv_protocol_badge_html(
        &view.daemon.protocol_surface,
    ));
    let tv_chrome_policy = header_view.chrome_policy(false);
    let tv_zone0_banner_html = if header_view.has_zone0_safe_area_banner() {
        render_web_canvas_zone0_banner(
            &tv_chrome_policy,
            &format!(
                "STALE — Offline {} s · Read-Only TV Wallboard",
                view.disconnected_secs
            ),
        )
    } else {
        String::new()
    };
    let fams = family_radios("sharbh");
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
<input class=\"sr-only\" type=\"checkbox\" id=\"cvd-safe\">\n\
{fams}\n\
<main class=\"tv-shell\" data-chrome-posture=\"canvas\" data-tv-borderless=\"true\" data-tv-density=\"comfortable\" data-tv-floor-pt=\"64\" data-tv-active-tile=\"{active_tile}\" data-tv-overscan-rect=\"{},{},{},{}\" data-tv-oled-shift=\"{oled_dx},{oled_dy}\">\n\
{tv_zone0_banner_html}\
<header class=\"tv-header\">\n\
<div>\n\
<div class=\"pills\"><span class=\"badge {badge_cls}\">{}</span>{daemon_tv_badge}{quota_tv_pill_html}<span class=\"badge\">Overscan: {}%</span>{posture_badges}</div>\n\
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
<div class=\"tv-kpi\"><div class=\"tv-stat\">1</div><div class=\"tv-label\">Places</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">{live_ptys}</div><div class=\"tv-label\">Presence</div></div>\n\
<div class=\"tv-kpi\"><div class=\"tv-stat\">0</div><div class=\"tv-label\">Roam Inbox</div></div>\n\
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
<label><input type=\"checkbox\" name=\"revert_files\" value=\"1\" checked> files</label>\
<button class=\"btn\" type=\"submit\">Revert</button></form>"
            );
            let settle_form = match t.status {
                srx_proto::ThreadStatus::Settled => format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/unsettle\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<button class=\"btn\" type=\"submit\">Unsettle</button></form>"
                ),
                srx_proto::ThreadStatus::Archived => String::new(),
                _ => format!(
                    "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/thread/settle\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"thread_id\" value=\"{tid}\">\
<button class=\"btn\" type=\"submit\">Settle</button></form>"
                ),
            };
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
{settle_form}\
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
<input type=\"hidden\" name=\"revert_files\" value=\"1\">\
<button class=\"btn\" type=\"submit\">Revert</button></form>",
                    html_escape(&cp.id),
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
<select name=\"roam_start_app\"><option value=\"home\"{}>roam start: home</option><option value=\"coding\"{}>roam start: coding</option></select>\
<select name=\"roam_chat_mode_default\"><option value=\"auto\"{}>chat: auto</option><option value=\"people\"{}>chat: people</option><option value=\"agent\"{}>chat: agent</option></select>\
<input type=\"number\" name=\"roam_transcript_detail_level\" min=\"1\" max=\"4\" value=\"{}\" placeholder=\"detail\">\
<input type=\"number\" name=\"roam_text_zoom_pct\" min=\"75\" max=\"175\" value=\"{}\" placeholder=\"zoom%\">\
<select name=\"roam_show_all_things\"><option value=\"true\"{}>all things: on</option><option value=\"false\"{}>all things: off</option></select>\
<select name=\"roam_place_inherit_default\"><option value=\"true\"{}>inherit: on</option><option value=\"false\"{}>inherit: off</option></select>\
<input type=\"text\" name=\"roam_public_hosts\" value=\"{}\" placeholder=\"public hosts\">\
<select name=\"roam_a2a_enabled\"><option value=\"true\"{}>a2a: on</option><option value=\"false\"{}>a2a: off</option></select>\
<select name=\"roam_canvas_follow_enabled\"><option value=\"true\"{}>canvas follow: on</option><option value=\"false\"{}>canvas follow: off</option></select>\
<select name=\"roam_widgets_sandbox_only\"><option value=\"true\"{}>widgets sandbox: on</option><option value=\"false\"{}>widgets sandbox: off</option></select>\
<select name=\"roam_backup_target\"><option value=\"disabled\"{}>backup: disabled</option><option value=\"local_dir\"{}>backup: local_dir</option><option value=\"relay_encrypted\"{}>backup: relay_encrypted</option></select>\
<select name=\"roam_onboarding_completed\"><option value=\"true\"{}>onboarded: yes</option><option value=\"false\"{}>onboarded: no</option></select>\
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
            sel(&live_settings.roam_start_app, "home"),
            sel(&live_settings.roam_start_app, "coding"),
            sel(&live_settings.roam_chat_mode_default, "auto"),
            sel(&live_settings.roam_chat_mode_default, "people"),
            sel(&live_settings.roam_chat_mode_default, "agent"),
            live_settings.roam_transcript_detail_level,
            live_settings.roam_text_zoom_pct,
            sel_bool(live_settings.roam_show_all_things, true),
            sel_bool(live_settings.roam_show_all_things, false),
            sel_bool(live_settings.roam_place_inherit_default, true),
            sel_bool(live_settings.roam_place_inherit_default, false),
            html_escape(&live_settings.roam_public_hosts.join(",")),
            sel_bool(live_settings.roam_a2a_enabled, true),
            sel_bool(live_settings.roam_a2a_enabled, false),
            sel_bool(live_settings.roam_canvas_follow_enabled, true),
            sel_bool(live_settings.roam_canvas_follow_enabled, false),
            sel_bool(live_settings.roam_widgets_sandbox_only, true),
            sel_bool(live_settings.roam_widgets_sandbox_only, false),
            sel(&live_settings.roam_backup_target, "disabled"),
            sel(&live_settings.roam_backup_target, "local_dir"),
            sel(&live_settings.roam_backup_target, "relay_encrypted"),
            sel_bool(live_settings.roam_onboarding_completed, true),
            sel_bool(live_settings.roam_onboarding_completed, false),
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
    let composer_html = if create_form.is_empty() {
        String::new()
    } else {
        format!("<div class=\"ws-composer\">{create_form}</div>")
    };
    format!(
        "{approvals_block}{rows}{composer_html}<details class=\"ws-collapse card-spacer\"><summary>Thread controls &amp; settings</summary>{filter_bar}{wt_git_block}{telemetry_block}{settings_block}{settings_form}</details>"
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

    let (
        files_mode,
        net_mode,
        thinking_mode,
        notif_on,
        keep_awake_on,
        browser_allow_csv,
        work_mode,
        browser_tab_muted,
    ) = daemon
        .antigravity_settings
        .as_ref()
        .map(|s| {
            (
                s.non_workspace_file_access.as_str(),
                s.internet_access.as_str(),
                s.thinking_level.as_str(),
                s.notifications_enabled,
                s.keep_awake,
                s.browser_allowlist.join(", "),
                s.work_mode.as_str(),
                s.browser_tab_muted,
            )
        })
        .unwrap_or((
            "ask",
            "ask",
            "high",
            true,
            false,
            String::new(),
            "software_engineering",
            false,
        ));

    let usage_badges = if let Some(u) = daemon.usage_summary.as_ref() {
        format!(
            "<span class=\"badge\">Tokens: {}/{}</span>\
<span class=\"badge\">Sessions: {}</span>",
            u.prompt_tokens, u.completion_tokens, u.active_sessions
        )
    } else {
        String::new()
    };
    let pool_card_html = render_quota_pool_card(daemon, tok, cur_dir_esc, is_operator);
    let host_discovery_card_html =
        render_host_discovery_card(daemon, tok, cur_dir_esc, is_operator);

    let selected = |cur: &str, opt: &str| if cur == opt { " selected" } else { "" };
    let checked = |on: bool| if on { " checked" } else { "" };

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
<input type=\"text\" name=\"url\" value=\"\" placeholder=\"http://&lt;branch&gt;-&lt;hash&gt;.localhost:3000\">\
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
<button class=\"btn\" type=\"submit\">Act on @eN</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/add-to-chat\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<input type=\"text\" name=\"handle\" value=\"@e1\" placeholder=\"@eN\">\
<input type=\"number\" name=\"frame_epoch\" value=\"0\" min=\"0\" placeholder=\"epoch\">\
<button class=\"btn\" type=\"submit\">Add @eN to Chat</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/logs\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<button class=\"btn\" type=\"submit\">Browser Logs</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/history\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<select name=\"action\"><option value=\"back\">Back</option><option value=\"forward\">Forward</option><option value=\"reload\">Reload</option></select>\
<button class=\"btn\" type=\"submit\">History</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/resize\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<input type=\"number\" name=\"width\" value=\"1280\" min=\"1\" placeholder=\"width\">\
<input type=\"number\" name=\"height\" value=\"720\" min=\"1\" placeholder=\"height\">\
<button class=\"btn\" type=\"submit\">Resize</button></form>\
<form method=\"post\" action=\"/workspace/daemon/browser/close\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"profile\" value=\"default\" placeholder=\"profile\">\
<button class=\"btn\" type=\"submit\">Close Profile</button></form>\
<h4>Design Mode (A/G/D)</h4>\
<form method=\"post\" action=\"/workspace/daemon/design/overlay\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<select name=\"toggle_key\"><option value=\"A\">A (Anatomy)</option><option value=\"G\">G (Grid)</option><option value=\"D\">D (Diff)</option></select>\
<button class=\"btn\" type=\"submit\">Toggle Overlay</button></form>\
<form method=\"post\" action=\"/workspace/daemon/design/sourcemap\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"map_rel_path\" placeholder=\"dist/app.js.map\">\
<input type=\"number\" name=\"generated_line\" value=\"0\" min=\"0\" placeholder=\"line\">\
<input type=\"number\" name=\"generated_column\" value=\"0\" min=\"0\" placeholder=\"col\">\
<button class=\"btn\" type=\"submit\">Resolve Map</button></form></div>\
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
<div><h4>Schedule Task (local time)</h4>\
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
<select name=\"preset\"><option value=\"request_review\"{}>request_review</option><option value=\"strict\"{}>strict</option><option value=\"proceed_in_sandbox\"{}>proceed_in_sandbox</option><option value=\"auto\"{}>auto</option></select>\
<select name=\"thinking_level\"><option value=\"low\"{}>low</option><option value=\"medium\"{}>medium</option><option value=\"high\"{}>high</option><option value=\"xhigh\"{}>xhigh</option></select>\
<select name=\"non_workspace_file_access\"><option value=\"deny\"{}>deny files</option><option value=\"ask\"{}>ask files</option><option value=\"allow\"{}>allow files</option></select>\
<select name=\"internet_access\"><option value=\"deny\"{}>deny net</option><option value=\"ask\"{}>ask net</option><option value=\"allow\"{}>allow net</option></select>\
<input type=\"text\" name=\"active_model\" value=\"{}\" placeholder=\"model\">\
<input type=\"text\" name=\"browser_allowlist\" value=\"{}\" placeholder=\"example.com, docs.rs\">\
<label><input type=\"checkbox\" name=\"sandbox_enabled\" value=\"1\"{}> Sandbox</label>\
<input type=\"hidden\" name=\"notifications_enabled\" value=\"0\">\
<label><input type=\"checkbox\" name=\"notifications_enabled\" value=\"1\"{}> Notifications</label>\
<input type=\"hidden\" name=\"keep_awake\" value=\"0\">\
<label><input type=\"checkbox\" name=\"keep_awake\" value=\"1\"{}> Keep Awake</label>\
<select name=\"work_mode\"><option value=\"software_engineering\"{}>software_engineering</option><option value=\"knowledge_work\"{}>knowledge_work</option></select>\
<input type=\"hidden\" name=\"browser_tab_muted\" value=\"0\">\
<label><input type=\"checkbox\" name=\"browser_tab_muted\" value=\"1\"{}> Mute Browser Tabs</label>\
<label><input type=\"checkbox\" name=\"project_scoped\" value=\"1\"> Project-scoped</label>\
<button class=\"btn btn-primary\" type=\"submit\">Save ADE Settings</button></form></div>\
</div>",
            html_escape(r#"{"kind":"click"}"#),
            selected(ade_preset, "request_review"),
            selected(ade_preset, "strict"),
            selected(ade_preset, "proceed_in_sandbox"),
            selected(ade_preset, "auto"),
            selected(thinking_mode, "low"),
            selected(thinking_mode, "medium"),
            selected(thinking_mode, "high"),
            selected(thinking_mode, "xhigh"),
            selected(files_mode, "deny"),
            selected(files_mode, "ask"),
            selected(files_mode, "allow"),
            selected(net_mode, "deny"),
            selected(net_mode, "ask"),
            selected(net_mode, "allow"),
            html_escape(ade_model),
            html_escape(&browser_allow_csv),
            checked(daemon.sandbox_enabled),
            checked(notif_on),
            checked(keep_awake_on),
            selected(work_mode, "software_engineering"),
            selected(work_mode, "knowledge_work"),
            checked(browser_tab_muted),
        )
    } else {
        "<p class=\"badge\">Observer mode: read-only Antigravity ADE view.</p>".to_owned()
    };

    let ade_bar_items = [
        (
            srx_kit::OverflowBarItem {
                id: "ade-model",
                min_width_px: 120,
                priority: 0,
            },
            format!("Model: {ade_model}"),
        ),
        (
            srx_kit::OverflowBarItem {
                id: "ade-thinking",
                min_width_px: 100,
                priority: 1,
            },
            format!("Thinking: {thinking_mode}"),
        ),
        (
            srx_kit::OverflowBarItem {
                id: "ade-breaker",
                min_width_px: 100,
                priority: 1,
            },
            format!("Breaker: {ade_breaker}"),
        ),
        (
            srx_kit::OverflowBarItem {
                id: "ade-preset",
                min_width_px: 110,
                priority: 2,
            },
            format!("Preset: {ade_preset}"),
        ),
        (
            srx_kit::OverflowBarItem {
                id: "ade-sandbox",
                min_width_px: 96,
                priority: 2,
            },
            format!("Sandbox: {}", daemon.sandbox_enabled),
        ),
    ];
    let ade_status_bar =
        crate::widgets::render_overflow_bar_html("ade-status-bar", 640, 8, &ade_bar_items);
    let ade_toggles_html = format!(
        "{}{}{}{}",
        crate::widgets::render_toggle_html(
            "ade-toggle-sandbox",
            &srx_kit::ToggleModel::switch(1, "Sandbox", daemon.sandbox_enabled),
        ),
        crate::widgets::render_toggle_html(
            "ade-toggle-notif",
            &srx_kit::ToggleModel::switch(2, "Notifications", notif_on),
        ),
        crate::widgets::render_toggle_html(
            "ade-toggle-keep-awake",
            &srx_kit::ToggleModel::switch(3, "Keep Awake", keep_awake_on),
        ),
        crate::widgets::render_toggle_html(
            "ade-toggle-tab-muted",
            &srx_kit::ToggleModel::switch(4, "Tab Muted", browser_tab_muted),
        ),
    );
    let preset_opts = ["strict", "proceed_in_sandbox", "auto"];
    let preset_idx = preset_opts
        .iter()
        .position(|p| *p == ade_preset)
        .unwrap_or(0);
    let preset_select = srx_kit::SelectModel::new(
        1,
        "Preset",
        "Choose preset",
        preset_opts
            .iter()
            .enumerate()
            .map(|(i, p)| srx_kit::ActionItemModel::new((i + 1) as u64, *p, ""))
            .collect(),
    )
    .with_selected(preset_idx);
    let thinking_opts = ["low", "medium", "high", "xhigh"];
    let thinking_idx = thinking_opts
        .iter()
        .position(|t| *t == thinking_mode)
        .unwrap_or(1);
    let thinking_select = srx_kit::SelectModel::new(
        2,
        "Thinking",
        "Choose level",
        thinking_opts
            .iter()
            .enumerate()
            .map(|(i, t)| srx_kit::ActionItemModel::new((i + 1) as u64, *t, ""))
            .collect(),
    )
    .with_selected(thinking_idx);
    let ade_selects_html = format!(
        "{}{}",
        crate::widgets::render_select_html("ade-select-preset", &preset_select),
        crate::widgets::render_select_html("ade-select-thinking", &thinking_select),
    );
    let ade_quick_menu = crate::widgets::render_context_menu_html(
        "ade-quick-menu",
        &srx_kit::ContextMenuModel::new(
            1,
            "Workbench Quick Actions",
            vec![
                srx_kit::MenuItem::action(1, "Spawn Subagent"),
                srx_kit::MenuItem::action(2, "Add Schedule"),
                srx_kit::MenuItem::separator(3),
                srx_kit::MenuItem::action(4, "Toggle Sandbox"),
            ],
            0,
            0,
            is_operator,
        ),
        !is_operator,
    );
    let ade_work_mode_radio = crate::widgets::render_radio_group_html(
        "ade-work-mode-radio",
        &srx_kit::RadioGroupModel::new(
            1,
            "Work Mode",
            vec![
                srx_kit::RadioOption::new(1, "software_engineering"),
                srx_kit::RadioOption::new(2, "knowledge_work"),
            ],
            srx_kit::RadioOrientation::Horizontal,
        )
        .with_selected(usize::from(work_mode == "knowledge_work")),
    );
    let ade_subagent_slider = crate::widgets::render_range_slider_html(
        "ade-subagent-cap-slider",
        &srx_kit::RangeSliderModel::single(
            1,
            "Subagents",
            0,
            16,
            1,
            i64::try_from(daemon.subagent_count).unwrap_or(16),
        )
        .with_read_only(true),
    );

    let ade_notes_textarea = crate::widgets::render_text_area_html(
        "ade-notes-textarea",
        &srx_kit::TextAreaModel::new(1, "Operator Notes", "No operator notes recorded.")
            .with_read_only(!is_operator),
        4,
    );
    let ade_calendar_html = crate::widgets::render_calendar_grid_html(
        "ade-schedule-calendar",
        &srx_kit::CalendarGridModel::new(
            1,
            "Schedule Calendar",
            srx_kit::CalendarDate::new(2026, 12, 29),
        ),
    );
    let ade_schedule_time_html = crate::widgets::render_time_input_html(
        "ade-schedule-time",
        &srx_kit::TimeInputModel::new(1, "Schedule Time", srx_kit::TimeValue::new(9, 0, 0)),
    );
    let mut ade_inbox = srx_kit::NotificationCenterModel::new(1, "Workbench Alerts");
    ade_inbox.push(
        srx_kit::NotificationEntry::new(
            1,
            srx_kit::ToastSeverity::Info,
            "Schedules",
            format!("{} configured", daemon.schedule_count),
            0,
        )
        .with_read(true),
    );
    let ade_notifications_html =
        crate::widgets::render_notification_center_html("ade-notification-center", &ade_inbox, 4);
    let ade_skeleton_html = crate::widgets::render_skeleton_placeholder_html(
        "ade-subagents-skeleton",
        &srx_kit::SkeletonPlaceholderModel::new(1, "Subagents", srx_kit::SkeletonVariant::Lines, 2)
            .with_active(daemon.subagents.is_empty()),
    );
    let ade_drop_zone_html = crate::widgets::render_file_drop_zone_html(
        "ade-file-drop-zone",
        &srx_kit::FileDropZoneModel::new(1, "Attachments")
            .with_allowed_extensions(["md", "txt", "rs", "yaml"])
            .with_disabled(!is_operator),
    );
    let ade_markdown_html = crate::widgets::render_markdown_viewer_html(
        "ade-workbench-markdown",
        &srx_kit::MarkdownViewerModel::new(
            1,
            "Workbench Summary",
            &format!("# Active Model\n- {ade_model}\n- preset: {ade_preset}"),
        ),
        3,
    );
    let ade_policy_collapsible_html = crate::widgets::render_collapsible_section_html(
        "ade-policy-collapsible",
        &srx_kit::CollapsibleSectionModel::new(
            1,
            "Policy Posture",
            vec![
                format!("files: {files_mode}"),
                format!("net: {net_mode}"),
                format!("work_mode: {work_mode}"),
            ],
            true,
        ),
        4,
    );
    let ade_subagent_meter_html = crate::widgets::render_meter_gauge_html(
        "ade-subagent-meter",
        &srx_kit::MeterGaugeModel::new(
            1,
            "Subagent Load",
            0,
            16,
            i64::try_from(daemon.subagent_count).unwrap_or(16),
        )
        .with_unit(" agents")
        .with_thresholds(8, 12, 0),
    );
    let browser_tag_items: Vec<String> = browser_allow_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let ade_browser_tags_html = crate::widgets::render_tag_input_html(
        "ade-browser-tags",
        &srx_kit::TagInputModel::new(1, "Browser Allowlist", browser_tag_items)
            .with_disabled(!is_operator),
    );
    let ade_timeline_events: Vec<srx_kit::TimelineEvent> = if daemon.subagents.is_empty() {
        vec![srx_kit::TimelineEvent::new(
            1,
            srx_kit::ToastSeverity::Pass,
            "now",
            "daemon",
            format!("{} schedules active", daemon.schedule_count),
        )]
    } else {
        daemon
            .subagents
            .iter()
            .take(4)
            .enumerate()
            .map(|(idx, sa)| {
                srx_kit::TimelineEvent::new(
                    (idx + 1) as u64,
                    srx_kit::ToastSeverity::Info,
                    &sa.state,
                    &sa.type_name,
                    &sa.role,
                )
            })
            .collect()
    };
    let ade_timeline_html = crate::widgets::render_timeline_feed_html(
        "ade-activity-timeline",
        &srx_kit::TimelineFeedModel::new(1, "Activity Timeline", ade_timeline_events),
        4,
    );
    let ade_budget_range_html = crate::widgets::render_dual_range_slider_html(
        "ade-budget-range",
        &srx_kit::DualRangeSliderModel::new(1, "Latency Budget", 0, 200, 16, 64, 4)
            .with_unit("ms")
            .with_disabled(!is_operator),
    );
    let ade_docs_link_html = crate::widgets::render_link_button_html(
        "ade-docs-link",
        &srx_kit::LinkButtonModel::new(
            1,
            "Prangri Docs",
            "https://docs.sharbh.dev/toolkit",
            srx_kit::LinkTargetKind::Docs,
        ),
    );
    let ade_json_tree_html = crate::widgets::render_json_tree_inspector_html(
        "ade-runtime-json-tree",
        &srx_kit::JsonTreeInspectorModel::new(
            1,
            "Runtime Snapshot",
            vec![
                srx_kit::JsonTreeNode::container(
                    1,
                    None,
                    0,
                    "runtime",
                    srx_kit::JsonValueKind::Object,
                    true,
                ),
                srx_kit::JsonTreeNode::leaf(
                    2,
                    Some(0),
                    1,
                    "model",
                    srx_kit::JsonValueKind::String,
                    ade_model,
                ),
                srx_kit::JsonTreeNode::leaf(
                    3,
                    Some(0),
                    1,
                    "preset",
                    srx_kit::JsonValueKind::String,
                    ade_preset,
                ),
            ],
        ),
        4,
    );
    let ade_transfer_html = crate::widgets::render_transfer_list_html(
        "ade-capability-transfer",
        &srx_kit::TransferListModel::new(
            1,
            "Capability Shuttle",
            vec![
                srx_kit::TransferItem::new(1, "net"),
                srx_kit::TransferItem::new(2, "mcp"),
            ],
            vec![
                srx_kit::TransferItem::new(3, "rules"),
                srx_kit::TransferItem::new(4, "skills"),
            ],
        )
        .with_disabled(!is_operator),
        4,
    );
    let ade_gauges_html = crate::widgets::render_radial_gauge_strip_html(
        "ade-radial-gauges",
        &srx_kit::RadialGaugeStripModel::new(
            1,
            "Runtime Gauges",
            vec![
                srx_kit::GaugeMetric::new(
                    1,
                    "8 ms",
                    "Frame Budget",
                    "target",
                    50,
                    srx_kit::GaugeTone::Ok,
                ),
                srx_kit::GaugeMetric::new(
                    2,
                    format!("{}/16", daemon.subagent_count),
                    "Subagents",
                    "active",
                    ((daemon.subagent_count.min(16) * 100) / 16) as u8,
                    srx_kit::GaugeTone::Info,
                ),
            ],
        ),
    );
    let ade_bento_html = crate::widgets::render_bento_grid_html(
        "ade-feature-bento",
        &srx_kit::BentoGridModel::new(
            1,
            "Toolkit Highlights",
            vec![
                srx_kit::BentoCard::new(
                    1,
                    6,
                    "Runtime",
                    "Zero Unsafe",
                    "Pure-Rust widgets",
                    srx_kit::GaugeTone::Ok,
                ),
                srx_kit::BentoCard::new(
                    2,
                    6,
                    "Parity",
                    "78/78 Catalog",
                    "Four surfaces",
                    srx_kit::GaugeTone::Accent,
                )
                .with_href("https://docs.sharbh.dev/toolkit"),
            ],
        ),
        4,
    );
    let ade_comparison_html = crate::widgets::render_comparison_matrix_html(
        "ade-comparison-matrix",
        &srx_kit::ComparisonMatrixModel::new(
            1,
            "Surface Parity",
            "Legacy",
            "Prangri",
            vec![srx_kit::ComparisonRow::new(
                1,
                "Widget Catalog",
                "13/78",
                17,
                "78/78",
                100,
                "+65",
                srx_kit::GaugeTone::Ok,
            )],
        )
        .with_evidence("Ledger", "Verified across four surfaces."),
        4,
    );
    let ade_island_cta_html = crate::widgets::render_island_cta_card_html(
        "ade-island-cta",
        &srx_kit::IslandCtaCardModel::new(
            1,
            "Prangri",
            "Prangri Native Path",
            "Explore shared widget contracts.",
            "Toolkit Docs",
            "https://docs.sharbh.dev/toolkit",
        )
        .with_badges(vec![srx_kit::CtaBadge::new(
            "Apache-2.0",
            srx_kit::GaugeTone::Ok,
        )]),
    );
    let ade_pipeline_html = crate::widgets::render_pipeline_flow_html(
        "ade-pipeline-flow",
        &srx_kit::PipelineFlowDiagramModel::new(
            1,
            "Execution Pipeline",
            vec![
                srx_kit::PipelineStage::new(1, "01", "Plan", "Spec DAG", srx_kit::GaugeTone::Info),
                srx_kit::PipelineStage::new(
                    2,
                    "02",
                    "Verify",
                    "Gate checks",
                    srx_kit::GaugeTone::Warn,
                ),
                srx_kit::PipelineStage::new(3, "03", "Land", "Signed push", srx_kit::GaugeTone::Ok),
            ],
        ),
    );
    let ade_drawer_html = crate::widgets::render_drawer_sheet_html(
        "ade-aux-drawer",
        &srx_kit::DrawerSheetModel::new(
            1,
            srx_kit::DrawerEdge::Right,
            "Operator Drawer",
            vec![format!("Active model: {ade_model}")],
            320,
            is_operator,
        ),
        4,
        !is_operator,
    );
    let ade_kanban_html = crate::widgets::render_kanban_board_html(
        "ade-work-kanban",
        &srx_kit::KanbanBoardModel::new(
            1,
            "Work Board",
            vec![
                srx_kit::KanbanColumn::new(
                    1,
                    "TODO",
                    vec![srx_kit::KanbanCard::new(
                        1,
                        "Review schedules",
                        srx_kit::KanbanPriority::P2,
                    )],
                ),
                srx_kit::KanbanColumn::new(
                    2,
                    "ACTIVE",
                    vec![srx_kit::KanbanCard::new(
                        2,
                        format!("Subagents: {}", daemon.subagent_count),
                        srx_kit::KanbanPriority::P1,
                    )],
                ),
                srx_kit::KanbanColumn::new(3, "DONE", Vec::new()),
            ],
        ),
        4,
    );

    format!(
        "<section class=\"card card-spacer\" aria-label=\"Antigravity ADE Workbench\">\
<h3>Antigravity ADE Workbench</h3>\
<div class=\"audit-list\">\
<div class=\"audit-row\">{ade_status_bar}</div>\
<div class=\"audit-row\">{ade_toggles_html}{ade_selects_html}</div>\
<div class=\"audit-row\">{ade_work_mode_radio}{ade_subagent_slider}</div>\
{ade_notes_textarea}\
{ade_calendar_html}\
{ade_schedule_time_html}\
{ade_notifications_html}\
{ade_skeleton_html}\
{ade_drop_zone_html}\
{ade_markdown_html}\
{ade_policy_collapsible_html}\
{ade_subagent_meter_html}\
{ade_browser_tags_html}\
{ade_timeline_html}\
{ade_budget_range_html}\
{ade_docs_link_html}\
{ade_json_tree_html}\
{ade_transfer_html}\
{ade_gauges_html}\
{ade_bento_html}\
{ade_comparison_html}\
{ade_island_cta_html}\
{ade_pipeline_html}\
{ade_kanban_html}\
{ade_drawer_html}\
{ade_quick_menu}\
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
{usage_badges}\
<span class=\"badge\">Schedules: {}</span>\
<span class=\"badge\">Subagents: {}/16</span>\
<span class=\"badge\">Customizations: {}</span>\
</div>\
{pool_card_html}
{host_discovery_card_html}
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
    // The prompt form sends its mode with each message, so start with the mode of that chat.
    let chat_mode = active_chat
        .map(|d| d.session.agent_mode.as_str())
        .or_else(|| daemon.chat_sessions.first().map(|s| s.agent_mode.as_str()))
        .unwrap_or("Build");
    let prompt_mode_opts: String = ["Build", "Plan", "General", "Explore"]
        .iter()
        .map(|mode| select_opt(mode, chat_mode))
        .collect();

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
        let arch_tag = if s.archived { " [archived]" } else { "" };
        let title_html = if s.title.is_empty() {
            String::new()
        } else {
            format!(" <strong>{}</strong>", html_escape(&s.title))
        };
        let op_btns = if is_operator && s.archived {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/chat/update\"><input type=\"hidden\" name=\"session_token\" value=\"{tok}\"><input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\"><input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\"><input type=\"hidden\" name=\"archived\" value=\"false\"><button class=\"btn\" type=\"submit\">Restore</button></form>"
            )
        } else if is_operator {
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
            "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}{arch_tag}</span><span class=\"plan-title\">{title_html} <code>{sid_esc}</code> ({} &middot; {}){parent_html}</span></span><div class=\"btn-row\">{open_btn}{op_btns}</div></div>",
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
                "<div class=\"plan-row\"><span class=\"plan-meta\"><span class=\"plan-key\">{}{taint_tag}</span><span class=\"chat-text\">{}</span></span></div>",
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
        let rename_form = if is_operator {
            format!(
                "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/update\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{}\">\
<input type=\"text\" name=\"title\" value=\"{}\" placeholder=\"Session title...\" required>\
<button class=\"btn\" type=\"submit\">Rename</button></form>",
                html_escape(&detail.session.session_id),
                html_escape(&detail.session.title),
            )
        } else {
            String::new()
        };
        let title_hdr = if detail.session.title.is_empty() {
            String::new()
        } else {
            format!(" — {}", html_escape(&detail.session.title))
        };
        format!(
            "<div class=\"card card-spacer\"><h3>Active Timeline: <code>{}</code>{title_hdr}</h3>\
{rename_form}\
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
<select name=\"agent_mode\">{prompt_mode_opts}</select>\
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

    let oc_settings_form = if is_operator {
        let cur = daemon.antigravity_settings.as_ref();
        let def_mode = cur.map_or("Build", |s| s.default_agent_mode.as_str());
        let def_buf = cur.map_or(20, |s| s.compaction_buffer_pct);
        let def_theme = html_escape(cur.map_or("sharbh-dark", |s| s.theme_slug.as_str()));
        let def_diff = cur.map_or("unified", |s| s.diff_mode.as_str());
        let def_think = cur.is_some_and(|s| s.show_thinking);
        let def_keymap = cur.map_or("cua", |s| s.keymap_mode.as_str());
        let def_revert = cur.is_none_or(|s| s.two_phase_revert);
        let def_voice = cur.is_none_or(|s| s.voice_safety_gate);
        let sel = |a: &str, b: &str| if a == b { " selected" } else { "" };
        format!(
            "<form method=\"post\" action=\"/workspace/daemon/settings\" class=\"card-spacer\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<div class=\"row\">\
<label class=\"field-lbl\">Agent Mode <select name=\"default_agent_mode\">\
<option value=\"Build\"{}>Build</option>\
<option value=\"Plan\"{}>Plan</option>\
<option value=\"General\"{}>General</option>\
<option value=\"Explore\"{}>Explore</option>\
</select></label>\
<label class=\"field-lbl\">Compaction % <input type=\"number\" name=\"compaction_buffer_pct\" min=\"5\" max=\"50\" value=\"{def_buf}\"></label>\
<label class=\"field-lbl\">Theme Slug <input type=\"text\" name=\"theme_slug\" value=\"{def_theme}\"></label>\
<label class=\"field-lbl\">Diff Mode <select name=\"diff_mode\">\
<option value=\"unified\"{}>Unified</option>\
<option value=\"split\"{}>Split</option>\
</select></label>\
<label class=\"field-lbl\">Keymap <select name=\"keymap_mode\">\
<option value=\"cua\"{}>cua</option>\
<option value=\"vim\"{}>vim</option>\
<option value=\"helix\"{}>helix</option>\
<option value=\"sublime\"{}>sublime</option>\
<option value=\"vscode\"{}>vscode</option>\
</select></label>\
<label class=\"field-lbl\">Thinking Blocks <select name=\"show_thinking\">\
<option value=\"0\"{}>Off</option>\
<option value=\"1\"{}>On</option>\
</select></label>\
<label class=\"field-lbl\">Two-Phase Revert <select name=\"two_phase_revert\">\
<option value=\"1\"{}>On</option>\
<option value=\"0\"{}>Off</option>\
</select></label>\
<label class=\"field-lbl\">Voice Safety Gate <select name=\"voice_safety_gate\">\
<option value=\"1\"{}>On</option>\
<option value=\"0\"{}>Off</option>\
</select></label>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Save OpenCode Settings</button></div>\
</form>",
            sel(def_mode, "Build"),
            sel(def_mode, "Plan"),
            sel(def_mode, "General"),
            sel(def_mode, "Explore"),
            sel(def_diff, "unified"),
            sel(def_diff, "split"),
            sel(def_keymap, "cua"),
            sel(def_keymap, "vim"),
            sel(def_keymap, "helix"),
            sel(def_keymap, "sublime"),
            sel(def_keymap, "vscode"),
            if !def_think { " selected" } else { "" },
            if def_think { " selected" } else { "" },
            if def_revert { " selected" } else { "" },
            if !def_revert { " selected" } else { "" },
            if def_voice { " selected" } else { "" },
            if !def_voice { " selected" } else { "" },
        )
    } else {
        String::new()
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
{oc_section_chips}\
<div class=\"btn-row\">{oc_env_segmented}{oc_kpi_sessions}{oc_model_combobox}</div>\
{oc_layout_divider}\
{oc_workflow_stepper}\
{oc_tab_panels}\
{oc_hub_tooltip}\
<p class=\"badge\">Session Stats: Sessions {} &middot; Pins {} &middot; Diff Comments {} &middot; Machines {} &middot; Auth Refs {}</p>\
<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/chat/select\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"text\" name=\"session_q\" placeholder=\"Filter sessions by title, id, mode, or repo...\">\
<label class=\"badge\"><input type=\"checkbox\" name=\"show_archived\" value=\"1\"> Show Archived</label>\
<button class=\"btn\" type=\"submit\">Filter Sessions</button>\
</form>\
<div id=\"oc-workflows\">{op_forms}</div>\
<details id=\"oc-settings\" class=\"card card-spacer\" open><summary><strong>Settings &amp; Security Hub (14 Categories)</strong></summary>\
{oc_theme_picker}\
{oc_theme_swatches}\
{oc_session_stepper}\
{oc_settings_form}\
<table class=\"code-table\"><tbody>{settings_rows}</tbody></table>\
</details>\
<details id=\"oc-providers\" class=\"card card-spacer\"><summary><strong>Curated Offline Provider Catalog (42 Providers)</strong></summary>\
<table class=\"code-table\"><tbody>{provider_rows}</tbody></table>\
</details>\
<details id=\"oc-dx\" class=\"card card-spacer\"><summary><strong>Slash Commands &amp; DX Reference (16 Commands)</strong></summary>\
{oc_quick_actions}\
{oc_shortcut_sheet}\
{oc_palette_hotkey}\
{oc_command_bar}\
{oc_terminal_pane}\
<table class=\"code-table\"><tbody>{slash_rows}</tbody></table>\
</details>\
</section>\n",
        daemon.chat_sessions.len(),
        daemon.pinned_ids.len(),
        daemon.diff_comments.len(),
        daemon.machines.len(),
        daemon.auth_accounts.len(),
        oc_section_chips = crate::widgets::render_chip_group_html(
            "opencode-section-chips",
            &srx_kit::ChipGroupModel::new(
                1,
                "Sections",
                vec![
                    srx_kit::ChipItem::new(1, "Chat").with_selected(true),
                    srx_kit::ChipItem::new(2, "Settings"),
                    srx_kit::ChipItem::new(3, "Providers"),
                    srx_kit::ChipItem::new(4, "DX"),
                ],
                false,
            ),
        ),
        oc_session_stepper = crate::widgets::render_numeric_stepper_html(
            "opencode-session-stepper",
            &srx_kit::NumericStepperModel::new(
                1,
                "Sessions",
                0,
                256,
                1,
                i64::try_from(daemon.chat_sessions.len()).unwrap_or(256),
            )
            .with_read_only(true),
        ),
        oc_theme_picker = crate::widgets::render_theme_picker_html(
            "opencode-theme-picker",
            &srx_kit::ThemePickerModel::new(1, "Active Theme", ThemeId::SharbhDark, false),
        ),
        oc_theme_swatches = crate::widgets::render_color_swatch_picker_html(
            "opencode-theme-swatches",
            &srx_kit::ColorSwatchPickerModel::new(
                1,
                "Theme Swatches",
                vec![
                    srx_kit::ColorSwatch::new(1, "Rust", 0xFFD9_532F),
                    srx_kit::ColorSwatch::new(2, "Gold", 0xFFF2_B705),
                    srx_kit::ColorSwatch::new(3, "Cobalt", 0xFF2D_6CDF),
                    srx_kit::ColorSwatch::new(4, "Emerald", 0xFF21_9653),
                ],
                4,
            )
            .with_selected(0),
        ),
        oc_terminal_pane = {
            let mut term = srx_kit::TerminalPaneModel::new(1, "Workbench Terminal");
            term.push_line(srx_kit::TerminalLine::new(
                1,
                srx_kit::TerminalLineKind::Command,
                format!("srx sessions --count {}", daemon.chat_sessions.len()),
            ));
            crate::widgets::render_terminal_pane_html("opencode-terminal-pane", &term, 4)
        },
        oc_quick_actions = crate::widgets::render_action_list_html(
            "opencode-quick-actions",
            &srx_kit::ActionListModel::new(
                1,
                "Quick Actions",
                vec![
                    srx_kit::ActionItemModel::new(1, "/help", "Command reference"),
                    srx_kit::ActionItemModel::new(2, "/settings", "Open settings hub"),
                    srx_kit::ActionItemModel::new(3, "/models", "Switch active model"),
                    srx_kit::ActionItemModel::new(4, "/compact", "Compact session context"),
                    srx_kit::ActionItemModel::new(5, "/diff", "Inspect pending diff"),
                ],
                srx_kit::ActionListOrientation::Vertical,
            ),
        ),
        oc_shortcut_sheet = crate::widgets::render_shortcut_help_html(
            "opencode-shortcut-sheet",
            &srx_kit::ShortcutHelpSheetModel::new(
                1,
                "Workbench Shortcuts",
                vec![
                    srx_kit::ShortcutEntry::new(1, "Nav", "/", "Filter command list"),
                    srx_kit::ShortcutEntry::new(2, "Chat", "Enter", "Submit prompt"),
                    srx_kit::ShortcutEntry::new(3, "Review", "f", "Fold boilerplate diff"),
                ],
                true,
            ),
            false,
            6,
        ),
        oc_palette_hotkey = crate::widgets::render_hotkey_recorder_html(
            "opencode-palette-hotkey",
            &srx_kit::HotkeyRecorderModel::new(
                1,
                "Command Palette",
                Some(srx_kit::KeyBinding::new(true, false, true, false, "P")),
            ),
        ),
        oc_command_bar = crate::widgets::render_command_bar_html(
            "opencode-command-bar",
            &srx_kit::CommandBarModel::new(
                1,
                "Hub Commands",
                vec![
                    srx_kit::CommandBarItem::button(1, "Palette").with_shortcut("Ctrl+Shift+P"),
                    srx_kit::CommandBarItem::separator(2),
                    srx_kit::CommandBarItem::toggle(3, "Operator", is_operator)
                        .with_shortcut("Alt+K"),
                ],
            ),
        ),
        oc_env_segmented = crate::widgets::render_segmented_control_html(
            "opencode-env-segmented",
            &srx_kit::SegmentedControlModel::new(
                1,
                "Env Mode",
                vec![
                    srx_kit::SegmentItem::new(1, "worktree"),
                    srx_kit::SegmentItem::new(2, "local"),
                ],
            )
            .with_selected(0),
        ),
        oc_kpi_sessions = crate::widgets::render_kpi_stat_card_html(
            "opencode-kpi-sessions",
            &srx_kit::KpiStatCardModel::new(
                1,
                "Sessions",
                daemon.chat_sessions.len().to_string(),
                srx_kit::ToastSeverity::Info,
            ),
        ),
        oc_model_combobox = crate::widgets::render_combobox_html(
            "opencode-model-combobox",
            &srx_kit::ComboboxModel::new(
                1,
                "Default Model",
                "Select model",
                vec![
                    srx_kit::ActionItemModel::new(1, "claude-sonnet-4", ""),
                    srx_kit::ActionItemModel::new(2, "claude-opus-4", ""),
                    srx_kit::ActionItemModel::new(3, "gpt-5", ""),
                    srx_kit::ActionItemModel::new(4, "local", ""),
                ],
            )
            .with_selected(0),
            4,
            !is_operator,
        ),
        oc_hub_tooltip = crate::widgets::render_tooltip_popover_html(
            "opencode-hub-tooltip",
            &srx_kit::TooltipPopoverModel::new(
                1,
                "Workbench Hint",
                "Zero-JS SSR active.",
                0,
                0,
                is_operator,
            ),
            !is_operator,
        ),
        oc_layout_divider = crate::widgets::render_split_divider_html(
            "opencode-layout-divider",
            &srx_kit::SplitDividerModel::new(
                1,
                "Layout Split",
                srx_kit::SplitTabOrientation::Row,
                5_000,
                8,
            ),
        ),
        oc_workflow_stepper = crate::widgets::render_stepper_wizard_html(
            "opencode-workflow-stepper",
            &srx_kit::StepperWizardModel::new(
                1,
                "Workflow",
                vec![
                    srx_kit::WizardStep::new(1, "Plan", "Draft")
                        .with_status(srx_kit::WizardStepStatus::Completed),
                    srx_kit::WizardStep::new(2, "Review", "Verify")
                        .with_status(srx_kit::WizardStepStatus::Active),
                    srx_kit::WizardStep::new(3, "Apply", "Commit"),
                ],
            )
            .with_orientation(srx_kit::WizardOrientation::Horizontal)
            .with_active(1),
        ),
        oc_tab_panels = crate::widgets::render_tab_panel_container_html(
            "opencode-tab-panels",
            &srx_kit::TabPanelContainerModel::new(
                1,
                "Workbench Panels",
                vec![
                    srx_kit::TabPanelPage::new(
                        1,
                        "Chat",
                        vec![format!("{} sessions", daemon.chat_sessions.len())],
                    ),
                    srx_kit::TabPanelPage::new(2, "Settings", vec!["14 categories".to_owned()],),
                    srx_kit::TabPanelPage::new(
                        3,
                        "Providers",
                        vec!["42 offline providers".to_owned()],
                    ),
                ],
            ),
            2,
        ),
    )
}

/// Renders a fail-closed error page carrying the exact `SRX-WEB-E0*` code.
pub fn render_error_page(egress: EgressTier, code: &str, message: &str) -> String {
    let ic_warn = render_icon_use("warning", OpticalSize::Size20, "srx-icon-warn");
    let sheet = srx_kit::DialogSheetModel::new(
        1,
        code,
        message,
        vec![srx_kit::ActionItemModel::new(1, "Return to Pairing", "/")],
        true,
    );
    let dialog_html =
        crate::widgets::render_dialog_sheet_html("error-dialog-sheet", &sheet, 1024, false);
    let body = format!(
        "<div class=\"alert alert-bad\">\
<h1>{ic_warn} {}</h1>\
<p>{}</p>\
{dialog_html}\
<div class=\"btn-row\"><a class=\"btn\" href=\"/\">Return to Pairing</a></div>\
</div>\n",
        html_escape(code),
        html_escape(message)
    );
    page_shell(code, egress, &body)
}

/// Renders a page that gives a typed chat message back when it was not sent or got no
/// answer. The text appears only in this response. It is not stored, logged, or put in a URL.
pub fn render_chat_draft_page(
    egress: EgressTier,
    title: &str,
    reason: &str,
    draft: &str,
) -> String {
    let ic_warn = render_icon_use("warning", OpticalSize::Size20, "srx-icon-warn");
    let body = format!(
        concat!(
            r#"<div class="alert alert-warn"><h1>{ic_warn} {title}</h1>"#,
            r#"<p>{reason}</p>"#,
            r#"<label class="field-lbl" for="srx-draft">Your message</label>"#,
            r#"<textarea id="srx-draft" rows="8" readonly aria-label="Your message">{draft}</textarea>"#,
            r#"<div class="btn-row"><a class="btn" href="/">Go to the start page</a></div></div>"#,
            "\n"
        ),
        ic_warn = ic_warn,
        title = html_escape(title),
        reason = html_escape(reason),
        draft = html_escape(draft)
    );
    page_shell(title, egress, &body)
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
    let active_tap = page
        .map(|p| p.tap.as_str())
        .unwrap_or(srx_proto::HUB_DEFAULT_TAP_ID);
    render_marketplace_page_for_tap(
        egress,
        page,
        active_tap,
        query,
        class_filter,
        active_shard,
        error_msg,
    )
}

/// Renders the read-only marketplace HTML catalog with an explicit active Trinity tap.
pub fn render_marketplace_page_for_tap(
    egress: EgressTier,
    page: Option<&MarketCatalogPage>,
    active_tap: &str,
    query: &str,
    class_filter: &str,
    active_shard: Option<&str>,
    error_msg: Option<&str>,
) -> String {
    let ic_pkg = render_icon_use("box", OpticalSize::Size20, "srx-icon-accent");
    let effective_tap = if active_tap.is_empty() {
        srx_proto::HUB_DEFAULT_TAP_ID
    } else {
        active_tap
    };
    let is_default_tap = effective_tap == srx_proto::HUB_DEFAULT_TAP_ID;
    let escaped_tap = html_escape(effective_tap);
    let encoded_tap = url_percent_encode(effective_tap);
    let tap_input = if is_default_tap {
        String::new()
    } else {
        format!("<input type=\"hidden\" name=\"tap\" value=\"{escaped_tap}\">")
    };
    let reset_href = if is_default_tap {
        "/marketplace".to_owned()
    } else {
        format!("/marketplace?tap={encoded_tap}")
    };
    let shard_input = active_shard
        .map(|s| {
            format!(
                "<input type=\"hidden\" name=\"shard\" value=\"{}\">",
                html_escape(s)
            )
        })
        .unwrap_or_default();
    let mut tap_pills = String::from("<div class=\"pills\" aria-label=\"Trinity taps\">");
    for (label, tap_id, href) in [
        (
            "Sharbh (hub)",
            srx_proto::HUB_DEFAULT_TAP_ID,
            "/marketplace",
        ),
        ("Shulni", "shulni", "/marketplace?tap=shulni"),
        ("Prangri", "prangri", "/marketplace?tap=prangri"),
    ] {
        let active_cls = if effective_tap == tap_id {
            "badge badge-ok"
        } else {
            "badge"
        };
        tap_pills.push_str(&format!(
            "<a class=\"{active_cls}\" href=\"{href}\">{label}</a>"
        ));
    }
    if !matches!(
        effective_tap,
        srx_proto::HUB_DEFAULT_TAP_ID | "shulni" | "prangri"
    ) {
        tap_pills.push_str(&format!(
            "<a class=\"badge badge-ok\" href=\"/marketplace?tap={encoded_tap}\">tap: {escaped_tap}</a>"
        ));
    }
    tap_pills.push_str("</div>");
    let mut meta_badges = format!(
        "<span class=\"badge badge-ok\">READ-ONLY</span><span class=\"badge badge-info\">0 B JS</span><span class=\"badge\">{}</span>",
        html_escape(&format!("{egress:?}")),
    );
    let mut shard_pills = String::new();
    if let Some(cat) = page {
        meta_badges.push_str(&format!(
            "<span class=\"badge badge-info\">snapshot v{}</span>\
<span class=\"badge\">crl epoch {}</span>\
<span class=\"badge\">tap {}</span>\
<span class=\"badge\">{} matched</span>\
<span class=\"badge\">{}</span>",
            cat.snapshot_version,
            cat.revocation_epoch,
            html_escape(&cat.tap),
            cat.total_matched,
            html_escape(&cat.source),
        ));
        if !cat.shards.is_empty() {
            shard_pills.push_str("<div class=\"pills\" aria-label=\"Display shards\">");
            shard_pills.push_str(&format!(
                "<a class=\"badge\" href=\"{reset_href}\">All Verified Manifests</a>"
            ));
            for shard in &cat.shards {
                let active_cls = if active_shard == Some(shard.shard_id.as_str()) {
                    "badge badge-ok"
                } else {
                    "badge"
                };
                let shard_href = if is_default_tap {
                    format!("/marketplace?shard={}", url_percent_encode(&shard.shard_id))
                } else {
                    format!(
                        "/marketplace?tap={encoded_tap}&amp;shard={}",
                        url_percent_encode(&shard.shard_id)
                    )
                };
                shard_pills.push_str(&format!(
                    "<a class=\"{active_cls}\" href=\"{shard_href}\">{} ({} · p{})</a>",
                    html_escape(&shard.shard_id),
                    html_escape(&shard.facet),
                    shard.page,
                ));
            }
            shard_pills.push_str("</div>");
        }
    }

    let mut body = format!(
        "<header class=\"catalog-bar\">\n\
<div class=\"catalog-bar-top\">\
<div class=\"catalog-bar-title\"><h1>{ic_pkg} Sharbh Marketplace</h1><p class=\"catalog-sub\">Verified offline catalog over cached Hub snapshots and display shards.</p></div>\
<div class=\"catalog-meta\">{meta_badges}</div>\
</div>\n\
<div class=\"catalog-controls\">\
{tap_pills}\
<form class=\"catalog-filter-form\" method=\"get\" action=\"/marketplace\">\
{tap_input}\
{shard_input}\
<label class=\"sr-only\" for=\"market-q\">Query</label>\
<input id=\"market-q\" type=\"text\" name=\"q\" value=\"{}\" placeholder=\"Filter id, class, or SPDX\">\
<label class=\"sr-only\" for=\"market-class\">Class</label>\
<input id=\"market-class\" type=\"text\" name=\"class\" value=\"{}\" placeholder=\"Class (e.g. skill)\">\
<button class=\"btn btn-primary\" type=\"submit\">Filter</button>\
<a class=\"btn\" href=\"{reset_href}\">Reset</a>\
</form>\
{shard_pills}\
{query_state_html}\
</div>\n\
</header>\n",
        html_escape(query),
        html_escape(class_filter),
        query_state_html = {
            let mut field =
                srx_kit::TextFieldModel::new(1, "Active Filter", "All verified packages", 256);
            let _ = field.insert_str(query);
            let matched = page.map_or(0u32, |p| u32::try_from(p.total_matched).unwrap_or(u32::MAX));
            let search_bar = srx_kit::SearchFilterBarModel::new(
                1,
                "Catalog Search",
                "Filter id, class, or SPDX",
            )
            .with_query(query)
            .with_matches(u32::from(matched > 0), matched);
            format!(
                "{}{}",
                crate::widgets::render_text_field_html("marketplace-query-state", &field),
                crate::widgets::render_search_filter_bar_html(
                    "marketplace-search-filter",
                    &search_bar,
                ),
            )
        },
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
    let total_pages = u32::try_from(cat.shards.len().max(1)).unwrap_or(1);
    let pager = srx_kit::PaginationBarModel::new(1, "Catalog Pages", 1, total_pages);
    body.push_str(&crate::widgets::render_pagination_bar_html(
        "marketplace-pagination",
        &pager,
        40,
    ));

    if cat.rows.is_empty() {
        let empty = srx_kit::EmptyStateCardModel::new(
            1,
            srx_kit::ToastSeverity::Info,
            "No Matching Entries",
            "No catalog entries matched this filter.",
        )
        .with_action("Reset Filter");
        body.push_str(&crate::widgets::render_empty_state_card_html(
            "marketplace-empty-state",
            &empty,
        ));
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
<dt>sha256</dt><dd><code class=\"sha-cell\" title=\"{}\">{}</code></dd>\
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
        let cols = vec![
            srx_kit::TableColumn::new(1, "Plugin", 24),
            srx_kit::TableColumn::new(2, "State", 12),
            srx_kit::TableColumn::new(3, "CRL", 14),
            srx_kit::TableColumn::new(4, "License", 12),
            srx_kit::TableColumn::new(5, "Digest", 20),
        ];
        let rows: Vec<srx_kit::TableRow> = plugins
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                srx_kit::TableRow::new(
                    idx as u64 + 1,
                    vec![
                        p.plugin_id.clone(),
                        p.state.as_str().to_owned(),
                        p.crl_state.as_cedar_str().to_owned(),
                        p.license_spdx.clone(),
                        p.bundle_cas_digest.clone(),
                    ],
                )
            })
            .collect();
        let table = srx_kit::DataTableModel::new(1, "Plugins", cols, rows);
        out.push_str(&crate::widgets::render_data_table_html(
            "plugin-catalog",
            &table,
            64,
        ));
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
    srx_proto::is_invisible_or_control(ch)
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
    pub soft_wrap: String,
    pub autosave: String,
    pub format_on_save: String,
    pub cursor_shape: String,
    pub buffer_font_size: u16,
    pub hard_tabs: bool,
    pub stripped_unsafe_keys: Vec<String>,
    pub thread_id: String,
    pub active_worktree: String,
    pub daemon_connected: bool,
    pub worktree_count: usize,
    pub op_count: usize,
    pub worktrees: Vec<String>,
    pub selected_thread: Option<String>,
    pub selected_worktree: Option<String>,
    pub blame_result: Option<String>,
    pub recent_ops: Vec<String>,
    pub open_comments: Vec<String>,
    pub resolved_comments: Vec<String>,
    pub zed_inventory: Vec<String>,
    pub peer_cursors: Vec<String>,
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
        let mut items: Vec<String> = Vec::new();
        if summary.selected_worktree.is_some() {
            items.push("<li><a href=\"/delta\">All worktrees</a></li>".to_owned());
        }
        for w in &summary.worktrees {
            let wt_id = w.split_whitespace().next().unwrap_or(w.as_str());
            let href = format!("/delta?worktree={}", url_percent_encode(wt_id));
            let active = summary.selected_worktree.as_deref() == Some(wt_id);
            if active {
                items.push(format!(
                    "<li><strong><a href=\"{href}\"><code>{}</code></a></strong> (filtered)</li>",
                    html_escape(w)
                ));
            } else {
                items.push(format!(
                    "<li><a href=\"{href}\"><code>{}</code></a></li>",
                    html_escape(w)
                ));
            }
        }
        format!("<ul>{}</ul>", items.join(""))
    };
    let thread_filter_html = if let Some(ref tid) = summary.selected_thread {
        format!(
            "<p><span class=\"badge badge-info\">Thread filter: <code>{}</code></span> <a href=\"/delta\">All threads</a></p>",
            html_escape(tid)
        )
    } else {
        String::new()
    };
    let blame_html = if let Some(ref res) = summary.blame_result {
        format!("<p><code>{}</code></p>", html_escape(res))
    } else {
        String::new()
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
    let resolved_comments_html = if summary.resolved_comments.is_empty() {
        "<p class=\"muted\">No resolved review comments.</p>".to_owned()
    } else {
        let items: Vec<String> = summary
            .resolved_comments
            .iter()
            .map(|c| format!("<li>{}</li>", html_escape(c)))
            .collect();
        format!("<ul>{}</ul>", items.join(""))
    };
    let zed_inventory_html = if summary.zed_inventory.is_empty() {
        "<p class=\"muted\">No .zed keymap, snippets, tasks, or debug configs detected.</p>"
            .to_owned()
    } else {
        let items: Vec<String> = summary
            .zed_inventory
            .iter()
            .map(|item| format!("<li><code>{}</code></li>", html_escape(item)))
            .collect();
        format!("<ul>{}</ul>", items.join(""))
    };
    let cursors_html = if summary.peer_cursors.is_empty() {
        "<p class=\"muted\">No active remote peer cursors.</p>".to_owned()
    } else {
        let items: Vec<String> = summary
            .peer_cursors
            .iter()
            .map(|c| format!("<li><code>{}</code></li>", html_escape(c)))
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
{thread_filter_html}\n\
<dl class=\"kv\">\
<dt>thread_id</dt><dd><code>{}</code></dd>\
<dt>active_worktree</dt><dd><code>{}</code></dd>\
<dt>base_keymap</dt><dd>{}</dd>\
<dt>layout_style</dt><dd>{}</dd>\
<dt>theme_mode</dt><dd>{}</dd>\
<dt>tab_size</dt><dd>{}</dd>\
<dt>relative_line_numbers</dt><dd>{}</dd>\
<dt>soft_wrap</dt><dd>{}</dd>\
<dt>autosave</dt><dd>{}</dd>\
<dt>format_on_save</dt><dd>{}</dd>\
<dt>cursor_shape</dt><dd>{}</dd>\
<dt>buffer_font_size</dt><dd>{}pt</dd>\
<dt>hard_tabs</dt><dd>{}</dd>\
</dl>\n\
{stripped_html}\n\
<h2>Virtual Worktrees</h2>\n\
{worktrees_html}\n\
<h2>Inspect Agent Blame (Read-Only)</h2>\n\
<form method=\"get\" action=\"/delta\">\
<input type=\"text\" name=\"blame\" placeholder=\"src/lib.rs:1\" required> \
<button class=\"btn\" type=\"submit\">Inspect Blame</button>\
</form>\n\
{blame_html}\n\
<h2>Recent Causal Operations</h2>\n\
{ops_html}\n\
<h2>Open Review Comments</h2>\n\
{comments_html}\n\
<h2>Resolved Review Comments</h2>\n\
{resolved_comments_html}\n\
<h2>Multiplayer Thread Peer Cursors</h2>\n\
{cursors_html}\n\
<h2>Workspace .zed Inventory (Passive)</h2>\n\
{zed_inventory_html}\n\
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
        html_escape(&summary.soft_wrap),
        html_escape(&summary.autosave),
        html_escape(&summary.format_on_save),
        html_escape(&summary.cursor_shape),
        summary.buffer_font_size,
        summary.hard_tabs,
    );
    page_shell("Delta Thread", egress, &body)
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
        assert!(catalog.contains("data-widget-id=\"plugin-catalog\""));
        assert!(catalog.contains("srx-widget-table"));
        assert!(!catalog.contains("style="));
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
    fn renders_ptc_trace_card_escaped_for_web_share_and_tv_kiosk() {
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x01; 16],
                approval_nonce: [0x02; 32],
                tool_name: "deploy<script>".to_owned(),
                server_id: Some("prod".to_owned()),
                resource_path: "https://example.test/<b>".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Needs <approval>".to_owned(),
                expires_ns: 5_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 3,
                script_sha256: srx_proto::ContentDigest([0x99; 32]),
                vm_ops_used: 44,
                host_calls_used: 1,
                peak_heap_bytes: 1_024,
                wall_ms: 9,
                taint_rank_in: TrustRank::VerifiedArtifact,
                taint_rank_out: TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read<file>".to_owned(),
                    ok: true,
                    byte_len: 12,
                    trust_rank: TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 3,
                    session_id: srx_proto::SessionId([0x04; 16]),
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: Some(srx_proto::ContentDigest([0x05; 32])),
                        post_digest: Some(srx_proto::ContentDigest([0x06; 32])),
                    }],
                }),
            },
        };

        let interactive =
            srx_kit::PtcTraceViewModel::from_run_rep(&rep, srx_proto::SurfaceKind::Web, false);
        let html = render_ptc_trace_card_html(&interactive);
        assert!(html.contains("NON-REVERSIBLE"));
        assert!(html.contains("deploy&lt;script&gt;"));
        assert!(html.contains("read&lt;file&gt;"));
        assert!(html.contains("ptc-approval-banner"));
        assert!(html.contains("ptc-rollback-summary"));
        assert!(!html.contains("<form"));
        assert!(!html.contains("<button"));
        assert!(!html.contains("<script>"));

        let op_html = render_ptc_trace_card_html_with_controls(
            &interactive,
            Some("tok-op"),
            "src",
            true,
            Some(srx_proto::SessionId([0x04; 16])),
        );
        assert!(op_html.contains("action=\"/workspace/daemon/ptc/resume\""));
        assert!(op_html.contains("action=\"/workspace/daemon/ptc/rollback\""));
        assert!(op_html.contains("name=\"decision\" value=\"approve\""));
        assert!(op_html.contains("name=\"decision\" value=\"deny\""));
        assert!(!op_html.contains("<script>"));

        let viewer_html = render_ptc_trace_card_html_with_controls(
            &interactive,
            Some("tok-view"),
            "src",
            false,
            Some(srx_proto::SessionId([0x04; 16])),
        );
        assert!(!viewer_html.contains("<form"));
        assert!(!viewer_html.contains("<button"));

        let share_op_html = render_ptc_trace_card_html_with_controls(
            &srx_kit::PtcTraceViewModel::from_run_rep(&rep, srx_proto::SurfaceKind::Web, true),
            Some("tok-op"),
            "src",
            true,
            Some(srx_proto::SessionId([0x04; 16])),
        );
        assert!(!share_op_html.contains("<form"));
        assert!(!share_op_html.contains("<button"));

        let share =
            srx_kit::PtcTraceViewModel::from_run_rep(&rep, srx_proto::SurfaceKind::Web, true);
        let share_html = render_ptc_trace_card_html(&share);
        assert!(share_html.contains("WEB_SHARE_READONLY_V1"));
        assert!(!share_html.contains("<button"));
        assert!(!share_html.contains("<form"));
        assert!(!share_html.contains("ptc-approval-banner"));
        assert!(!share_html.contains("ptc-rollback-summary"));

        let tv =
            srx_kit::PtcTraceViewModel::from_run_rep(&rep, srx_proto::SurfaceKind::TvKiosk, false);
        let tv_html = render_ptc_trace_card_html(&tv);
        assert!(tv_html.contains("ptc-status-pill"));
        assert!(tv_html.contains("Read-only TV"));
        assert!(!tv_html.contains("<button"));
        assert!(!tv_html.contains("<form"));
        assert!(!tv_html.contains("read&lt;file&gt;"));

        let tv_view = TvWallboardView {
            egress: EgressTier::AirgapLocal,
            workspace_label: "demo",
            active_sessions: 1,
            plan_board: &WorkspacePlanBoard::default(),
            daemon: &DaemonSnapshot::default(),
            disconnected_secs: 0,
            refresh_secs: Some(5),
            focus_tile: 1,
            oled_minute_tick: 0,
        };
        let tv_page = render_tv_wallboard_with_ptc_trace(&tv_view, Some(&interactive));
        assert!(tv_page.contains("ptc-status-pill"));
        assert!(tv_page.contains("Read-only TV"));
        assert!(!tv_page.contains("ptc-approval-banner"));
        assert!(!tv_page.contains("<button"));
        assert!(!tv_page.contains("<form"));
        assert!(!tv_page.contains("<script"));
    }

    #[test]
    fn ptc_trace_escapes_xss_and_redacts_secrets_on_workspace_and_tv_pages() {
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "<script>alert(1)</script>".to_owned(),
                server_id: Some("\"><img src=x onerror=alert(1)>".to_owned()),
                resource_path: "\"><img src=x onerror=alert(1)>".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "leak sk-ant-secretvalue123456789012345 <script>alert(1)</script>"
                    .to_owned(),
                expires_ns: 9_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 9,
                script_sha256: srx_proto::ContentDigest([0xAA; 32]),
                vm_ops_used: 12,
                host_calls_used: 1,
                peak_heap_bytes: 512,
                wall_ms: 4,
                taint_rank_in: TrustRank::VerifiedArtifact,
                taint_rank_out: TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "\"><img src=x onerror=alert(1)>".to_owned(),
                    ok: true,
                    byte_len: 8,
                    trust_rank: TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: None,
            },
        };
        let trace =
            srx_kit::PtcTraceViewModel::from_run_rep(&rep, srx_proto::SurfaceKind::Web, false);
        let sess = WebSessionSummary {
            session_token: "tok-1".to_owned(),
            sas_code: "123456".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999_999,
            gpu_backend: "CPU".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "f2".to_owned(),
        };
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        let ws_html = render_workspace_page_with_ptc_trace(
            &WorkspaceView {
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
                browser_snapshot: None,
            },
            Some(&trace),
        );
        assert!(!ws_html.contains("<script>alert(1)</script>"));
        assert!(!ws_html.contains("<img src=x"));
        assert!(!ws_html.contains("sk-ant-secretvalue"));

        let tv_html = render_tv_wallboard_with_ptc_trace(
            &TvWallboardView {
                egress: EgressTier::AirgapLocal,
                workspace_label: "sharbh",
                active_sessions: 1,
                plan_board: &board,
                daemon: &daemon,
                disconnected_secs: 0,
                refresh_secs: Some(5),
                focus_tile: 1,
                oled_minute_tick: 0,
            },
            Some(&trace),
        );
        assert!(!tv_html.contains("<script>alert(1)</script>"));
        assert!(!tv_html.contains("<img src=x"));
        assert!(!tv_html.contains("sk-ant-secretvalue"));
        assert!(!tv_html.contains("<button"));
        assert!(!tv_html.contains("<form"));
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
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "f2".to_owned(),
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
            ".morph-trigger-val",
            ".morph-cap--f0",
            ".morph-cap--f4",
            ".morph-cap--f5",
            ".morph-auto-row",
            "border-style: dashed",
            "backdrop-filter: none !important",
            "#morph-f0:checked",
            "#morph-f1:checked",
            "#morph-f2:checked",
            "#morph-f3:checked",
            "#morph-f4:checked",
            "#morph-f5:checked",
            ":root:has(#morph-f0:checked) .ws-kbd-pop",
            ":root:has(#morph-f4:checked) .ws-kbd-pop",
            ":root:has(#morph-f5:checked) .ws-kbd-pop",
            "prefers-reduced-motion",
            "#cvd-safe:checked",
        ] {
            assert!(css.contains(needle), "missing morph CSS fragment: {needle}");
        }

        let html = render_pairing_page(EgressTier::AirgapLocal, true, "0011223344556677", None, 0);
        assert!(html.contains("name=\"srx-morph\""));
        assert!(html.contains("popover=\"auto\""));
        assert!(html.contains("popovertarget=\"srx-morph-pop\""));
        assert!(html.contains("morph-trigger-val"));
        assert!(html.contains("morph-cap--f0"));
        assert!(html.contains("morph-cap--f4"));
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
            browser_snapshot: None,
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
            thread_id: Some("thr-7".to_owned()),
            action_digest: Some("0123456789abcdef".to_owned()),
            action_risk: Some("Non-Reversible".to_owned()),
            payload_blake3: None,
            assurance_ext: None,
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
            browser_snapshot: None,
        });
        assert!(pending_html.contains("data-approval-beacon=\"true\""));
        assert!(pending_html.contains("href=\"#srx-approvals\""));
        assert!(pending_html.contains("Approval Pending (1)"));
        assert!(pending_html.contains("approval-capsule-active"));
        assert!(pending_html.contains("thread=thr-7"));
        assert!(pending_html.contains("digest=0123456789abcdef"));
        assert!(pending_html.contains("Non-Reversible"));
        assert!(pending_html.contains("badge-warn"));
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
            browser_snapshot: None,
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
        assert!(html.contains("name=\"revert_files\" value=\"1\""));
        assert!(!html.contains("name=\"expected_tree_oid\" value=\"0123456789abcdef"));
        assert!(html.contains("/workspace/daemon/thread/settle"));
        assert!(!html.contains("/workspace/daemon/thread/unsettle"));
        assert!(html.contains("/workspace/daemon/thread/archive"));

        daemon.threads[0].status = srx_proto::ThreadStatus::Settled;
        let settled_html =
            render_thread_hub_html(&daemon, EgressTier::AirgapLocal, "tok-1", "", true);
        assert!(settled_html.contains("/workspace/daemon/thread/unsettle"));
        assert!(!settled_html.contains("/workspace/daemon/thread/settle"));
        let obs_html = render_thread_hub_html(&daemon, EgressTier::AirgapLocal, "tok-1", "", false);
        assert!(!obs_html.contains("/workspace/daemon/thread/settle"));
        assert!(!obs_html.contains("/workspace/daemon/thread/unsettle"));
        daemon.threads[0].status = srx_proto::ThreadStatus::Active;
        assert!(html.contains("/workspace/daemon/worktree/commit"));
        assert!(html.contains("/workspace/daemon/worktree/pr-draft"));
        assert!(html.contains("Push blocked (AirgapLocal)"));
        assert!(!html.contains("/workspace/daemon/worktree/push"));
        assert!(html.contains("0123456789"));
        assert!(html.contains("pre-refactor"));
        assert!(html.contains("Keep public traits stable"));
        assert!(html.contains("BYO Model: claude-sonnet"));
        assert!(html.contains("1200 in / 340 out"));
        assert!(html.contains("127.0.0.1:3773"));
        assert!(html.contains("Untrusted t3.json Hooks: Blocked"));
        assert!(html.contains("Save T3 Settings"));
        assert!(html.contains("value=\"auto\""));
        assert!(html.contains("value=\"people\""));
        assert!(html.contains("value=\"agent\""));
        assert!(!html.contains("value=\"chat_mode\""));
        assert!(html.contains("min=\"1\" max=\"4\""));
        assert!(html.contains("min=\"75\" max=\"175\""));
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
        assert!(!active_html.contains("[BLE:GATT]"));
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
        let active_tel_header = render_posture_badges_html(
            EgressTier::LanVpnMesh,
            &daemon.airgap_view,
            &active_ble_tel,
        );
        assert!(active_tel_header.contains("BLE:ACTIVE"));
        assert!(active_tel_header.contains("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1"));
        assert!(!active_tel_header.contains("<script"));
        assert!(!active_tel_header.contains("style=\""));
        let airgap_tel_header = render_posture_badges_html(
            EgressTier::AirgapLocal,
            &daemon.airgap_view,
            &active_ble_tel,
        );
        assert!(airgap_tel_header.contains("AIRGAP:LOCAL"));
        assert!(!airgap_tel_header.contains("BLE:ACTIVE"));
        assert!(!airgap_tel_header.contains("[BLE:L2CAP]"));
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

        // Idle active BLE without explicit transport_mode omits [BLE:GATT] in card as well.
        let idle_card = render_proximity_disclosure_card_html(
            EgressTier::LanVpnMesh,
            &daemon.airgap_view,
            &daemon.proximity_view,
        );
        assert!(idle_card.contains("Proximity Mesh Disclosures (BLE:ACTIVE)"));
        assert!(!idle_card.contains("[BLE:GATT]"));

        // ANSI CSI/OSC and BiDi overrides are stripped before HTML escaping in tooltip and card.
        let mut dirty_ble = active_ble_tel;
        dirty_ble.hostname_exposure_warning =
            "\x1b[31mBLE 0x2A00\u{202E} exposed\x1b[0m".to_owned();
        dirty_ble.oversize_fallback_hint = "srx bundle\u{202E} export".to_owned();
        let dirty_header =
            render_posture_badges_html(EgressTier::LanVpnMesh, &daemon.airgap_view, &dirty_ble);
        assert!(dirty_header.contains("BLE 0x2A00 exposed"));
        assert!(!dirty_header.contains('\x1b'));
        assert!(!dirty_header.contains('\u{202E}'));
        let dirty_card = render_proximity_disclosure_card_html(
            EgressTier::LanVpnMesh,
            &daemon.airgap_view,
            &dirty_ble,
        );
        assert!(dirty_card.contains("BLE 0x2A00 exposed"));
        assert!(dirty_card.contains("srx bundle export"));
        assert!(!dirty_card.contains('\x1b'));
        assert!(!dirty_card.contains('\u{202E}'));
    }

    #[test]
    fn posture_badges_and_proximity_card_fail_closed_on_invalid_posture_and_multiline_hazards() {
        let mut airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
        airgap.badge_label = "\x1b[31mLAN:\nMESH\r\t\u{202E}".to_owned();

        let mut invalid_posture = ProximitySurfaceView::active(600, None);
        invalid_posture.posture = srx_proto::ProximityPosture::Disabled;
        assert!(
            !render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &invalid_posture)
                .contains("BLE:ACTIVE")
        );
        assert!(
            render_proximity_disclosure_card_html(
                EgressTier::LanVpnMesh,
                &airgap,
                &invalid_posture
            )
            .is_empty()
        );

        let mut zero_ttl = ProximitySurfaceView::active(600, None);
        zero_ttl.ttl_remaining_secs = 0;
        assert!(
            !render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &zero_ttl)
                .contains("BLE:ACTIVE")
        );
        assert!(
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &zero_ttl)
                .is_empty()
        );

        let mut over_ttl = ProximitySurfaceView::active(600, None);
        over_ttl.ttl_remaining_secs = 86_401;
        assert!(
            !render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &over_ttl)
                .contains("BLE:ACTIVE")
        );
        assert!(
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &over_ttl)
                .is_empty()
        );

        let mut bad_dtn = ProximitySurfaceView::active(600, None);
        bad_dtn.transport_mode = Some("l2cap_coc".to_owned());
        bad_dtn.spool_control = 2;
        bad_dtn.spool_bulk = 2;
        bad_dtn.spool_queued = 1;
        assert!(
            !render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &bad_dtn)
                .contains("BLE:ACTIVE")
        );
        assert!(
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &bad_dtn)
                .is_empty()
        );

        let mut multiline = ProximitySurfaceView::active(600, None);
        multiline.badge_label = "\x1b[31mBLE:\nACTIVE\r\t\u{202E}".to_owned();
        multiline.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
        multiline.controller_power_disclosure = "ctrl\npower\r\t".to_owned();
        multiline.oversize_fallback_hint = "srx\nbundle\r\t".to_owned();
        let header = render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &multiline);
        assert!(header.contains(">LAN:MESH<"));
        assert!(header.contains(">BLE:ACTIVE<"));
        assert!(header.contains("title=\"0x2A00warn\""));
        assert!(!header.contains(['\n', '\r', '\t']));

        let card =
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &multiline);
        assert!(card.contains("0x2A00warn"));
        assert!(card.contains("ctrlpower"));
        assert!(card.contains("srxbundle"));
        assert!(!card.contains(['\r', '\t']));

        let mut emptied_badge = ProximitySurfaceView::active(600, None);
        emptied_badge.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
        assert!(
            !render_posture_badges_html(EgressTier::LanVpnMesh, &airgap, &emptied_badge)
                .contains("badge-warn")
        );

        let mut emptied_disc = ProximitySurfaceView::active(600, None);
        emptied_disc.controller_power_disclosure = "\x1b[31m\n\r\t\u{202E}".to_owned();
        assert!(
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &emptied_disc)
                .is_empty()
        );
    }

    #[test]
    fn optical_frontier_card_renders_strict_csp_html_and_fails_closed() {
        let verified = OpticalFrontierSurfaceView {
            workspace_id: "ws-airgap-25".to_owned(),
            repo_head_short: "0123456789ab".to_owned(),
            frame_count: 1,
            signature_verified: true,
            airgap_enforced: true,
        };
        let html = render_optical_frontier_card_html(&verified);
        assert!(html.contains("optical-frontier-card"));
        assert!(html.contains("data-surface=\"optical-frontier\""));
        assert!(html.contains("role=\"region\""));
        assert!(html.contains("aria-label=\"Optical SyncFrontier\""));
        assert!(html.contains("[QR:1/1 SIG:VERIFIED AIRGAP]"));
        assert!(html.contains("ws-airgap-25"));
        assert!(html.contains("0123456789ab"));
        assert!(html.contains("SIG:VERIFIED"));
        assert!(html.contains("AirgapLocal"));
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("javascript:"));
        assert!(!lower.contains("onload="));
        assert!(!lower.contains("onclick="));

        let unverified = OpticalFrontierSurfaceView {
            workspace_id: "ws-lan-25".to_owned(),
            repo_head_short: "abcdef01".to_owned(),
            frame_count: 3,
            signature_verified: false,
            airgap_enforced: false,
        };
        let unverified_html = render_optical_frontier_card_html(&unverified);
        assert!(unverified_html.contains("[QR:3/3 SIG:UNVERIFIED]"));
        assert!(unverified_html.contains("SIG:UNVERIFIED"));
        assert!(unverified_html.contains("Standard"));
        assert!(!unverified_html.contains("AIRGAP"));

        let forged_ws = OpticalFrontierSurfaceView {
            workspace_id: "ws<script>".to_owned(),
            ..verified.clone()
        };
        let forged_head = OpticalFrontierSurfaceView {
            repo_head_short: "not-hex!".to_owned(),
            ..verified.clone()
        };
        let zero_frames = OpticalFrontierSurfaceView {
            frame_count: 0,
            ..verified.clone()
        };
        let nine_frames = OpticalFrontierSurfaceView {
            frame_count: 9,
            ..verified
        };
        for invalid in [forged_ws, forged_head, zero_frames, nine_frames] {
            assert!(render_optical_frontier_card_html(&invalid).is_empty());
        }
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
    }

    #[test]
    fn posture_header_and_cards_enforce_live_airgap_view_override_and_blank_badge_fallback() {
        let mut blank_airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
        blank_airgap.badge_label = "   ".to_owned();
        let disabled_ble = ProximitySurfaceView::disabled();
        let fallback_html =
            render_posture_badges_html(EgressTier::LanVpnMesh, &blank_airgap, &disabled_ble);
        assert!(fallback_html.contains(">LanVpnMesh<"));
        assert!(!fallback_html.contains(">   <"));

        let airgap_local_view =
            AirgapSurfaceView::from_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Clear);
        let active_ble = ProximitySurfaceView::active(600, None);
        let mesh_banner = srx_kit::MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![srx_kit::MeshPeerBadge {
                peer_short_id: "deadbeef".to_owned(),
                trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("mesh".to_owned()),
            }],
        };
        let id_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 1,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        let identity_view =
            IdentityStatusView::from_status_resp(&id_status, Some(EgressTier::LanVpnMesh));
        let identity_detail = IdentityDetailView {
            status: identity_view.clone(),
            ..IdentityDetailView::default()
        };
        let daemon = DaemonSnapshot {
            connected: true,
            airgap_view: airgap_local_view,
            proximity_view: active_ble,
            mesh_banner,
            identity_view,
            identity_detail,
            ..DaemonSnapshot::default()
        };
        let board = WorkspacePlanBoard::default();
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
        assert!(tv_html.contains("AIRGAP:LOCAL"));
        assert!(!tv_html.contains("MESH:"));
        assert!(!tv_html.contains("BLE:ACTIVE"));
        assert!(tv_html.contains("ID:LOCAL-ONLY"));
        assert!(!tv_html.contains("ID:1D"));

        let session = WebSessionSummary {
            session_token: "tok-w62".to_owned(),
            sas_code: "000-000".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999,
            gpu_backend: "Software".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "plain".to_owned(),
        };
        let probe = PolicyProbeInput::default();
        let ws_html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
            session: &session,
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
            browser_snapshot: None,
        });
        assert!(ws_html.contains("AIRGAP:LOCAL"));
        assert!(!ws_html.contains("MESH:"));
        assert!(!ws_html.contains("BLE:ACTIVE"));
        assert!(ws_html.contains("ID:LOCAL-ONLY"));
        assert!(!ws_html.contains("ID:1D"));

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
        assert!(html.contains("Background Tasks"));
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
            browser_snapshot: None,
        });

        assert!(html.contains("class=\"skip-link\""));
        assert!(html.contains("href=\"#ws-main\""));
        assert!(html.contains("id=\"ws-main\""));
        assert!(html.contains("class=\"ws-kbd-drawer\""));
        assert!(html.contains("<span class=\"badge badge-bad\">[HIGH]</span>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
    }

    #[test]
    fn identity_badge_renders_on_workspace_and_tv_wallboard_with_airgap_override() {
        let lan_airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let id_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 3,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        let identity_view =
            IdentityStatusView::from_status_resp(&id_status, Some(EgressTier::LanVpnMesh));

        let lan_badge = render_identity_status_badge_html(EgressTier::LanVpnMesh, &identity_view);
        assert!(lan_badge.contains("badge-info"));
        assert!(lan_badge.contains("ID:3D"));
        assert!(!lan_badge.contains("SRX-RK1-"));

        let airgap_badge =
            render_identity_status_badge_html(EgressTier::AirgapLocal, &identity_view);
        assert!(airgap_badge.contains("badge-warn"));
        assert!(airgap_badge.contains("ID:LOCAL-ONLY"));
        assert!(!airgap_badge.contains("style=\""));

        let daemon = DaemonSnapshot {
            connected: true,
            status_message: "live".to_owned(),
            airgap_view: lan_airgap,
            identity_view,
            ..DaemonSnapshot::default()
        };
        let board = WorkspacePlanBoard::default();
        let ws_html = page_shell_with_mesh_posture(
            "Workspace",
            EgressTier::LanVpnMesh,
            &daemon.airgap_view,
            &daemon.proximity_view,
            &daemon.mesh_banner,
            &daemon.identity_view,
            "<p>ok</p>",
        );
        assert!(ws_html.contains("ID:3D"));
        assert!(!ws_html.contains("<script"));
        assert!(!ws_html.contains("SRX-RK1-"));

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
        assert!(tv_html.contains("ID:3D"));

        let pq_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: vec![srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::Secrets,
                current_epoch: 3,
                envelope_ver: 2,
            }],
        };
        let pq_view =
            IdentityStatusView::from_status_resp(&pq_status, Some(EgressTier::LanVpnMesh))
                .with_v040_details(
                    Some(&srx_proto::IdFederationListResp {
                        bindings: vec![srx_proto::FederatedAttestationRecord {
                            attestation_id_hex: "0123456789abcdef".to_owned(),
                            kind: srx_proto::FederationKind::OidcJwks,
                            issuer: "https://idp.example.com".to_owned(),
                            subject: "alice@example.com".to_owned(),
                            audience: "sharbh".to_owned(),
                            jwks_kid: "kid-1".to_owned(),
                            did_web: None,
                            issued_ns: 1,
                            expires_ns: 2,
                            revoked: false,
                        }],
                    }),
                    Some(&srx_proto::IdProfileListResp {
                        profiles: vec![srx_proto::IdentityProfileSummary {
                            slug: "work".to_owned(),
                            active: true,
                            is_default: false,
                        }],
                    }),
                );
        let pq_badge = render_identity_status_badge_html(EgressTier::LanVpnMesh, &pq_view);
        assert!(pq_badge.contains("ID:2D+PQ"));
        assert!(pq_badge.contains("title=\"ID:2D+PQ | 1 fed | 1 prof (work)\""));
        assert!(!pq_badge.contains("<script"));
        assert!(!pq_badge.contains("style=\""));
        let pq_airgap = render_identity_status_badge_html(EgressTier::AirgapLocal, &pq_view);
        assert!(pq_airgap.contains("ID:LOCAL-ONLY"));
        assert!(pq_airgap.contains("badge-warn"));
        assert!(!tv_html.contains("<form"));
        assert!(!tv_html.contains("<script"));
        assert!(!tv_html.contains("style=\""));
        assert!(!tv_html.contains("SRX-RK1-"));
    }

    #[test]
    fn identity_detail_card_enforces_no_js_airgap_kiosk_and_tv_isolation() {
        let inactive = render_identity_detail_card_html(
            EgressTier::LanVpnMesh,
            false,
            &IdentityDetailView::inactive(),
        );
        assert!(inactive.is_empty());

        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 1,
            vault_epochs: vec![
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::AppearanceWallboard,
                    current_epoch: 2,
                    envelope_ver: 1,
                },
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::Secrets,
                    current_epoch: 5,
                    envelope_ver: 2,
                },
            ],
        };
        let devices = srx_proto::IdDeviceListResp {
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            devices: vec![srx_proto::IdDeviceRecord {
                node_id_hex: "aabbccddeeff0011".to_owned(),
                device_label: "macbook-studio <tag>".to_owned(),
                surface_kind: srx_proto::SurfaceKind::DesktopGui,
                vault_mask: 0b1_1111,
                role: srx_proto::SignerRole::DeviceAdmin,
                revoked: false,
            }],
        };
        let fed = srx_proto::IdFederationListResp {
            bindings: vec![srx_proto::FederatedAttestationRecord {
                attestation_id_hex: "0123456789abcdef".to_owned(),
                kind: srx_proto::FederationKind::OidcJwks,
                issuer: "https://idp.example.com".to_owned(),
                subject: "SRX-RK1-NEVER-DISPLAY".to_owned(),
                audience: "sharbh".to_owned(),
                jwks_kid: "kid-1".to_owned(),
                did_web: None,
                issued_ns: 1,
                expires_ns: 2,
                revoked: false,
            }],
        };
        let profiles = srx_proto::IdProfileListResp {
            profiles: vec![srx_proto::IdentityProfileSummary {
                slug: "work-eu".to_owned(),
                active: true,
                is_default: false,
            }],
        };
        let detail = IdentityDetailView::from_responses(
            &status,
            Some(EgressTier::LanVpnMesh),
            Some(&devices),
            Some(&fed),
            Some(&profiles),
        );

        let html = render_identity_detail_card_html(EgressTier::LanVpnMesh, false, &detail);
        assert!(html.contains("id=\"srx-identity-detail\""));
        assert!(html.contains("data-readonly=\"true\""));
        assert!(html.contains("ID:2D+PQ"));
        assert!(html.contains("Active (v2)"));
        assert!(html.contains("macbook-studio &lt;tag&gt;"));
        assert!(html.contains("https://idp.example.com"));
        assert!(html.contains("work-eu (active)"));
        assert!(html.contains("[REDACTED]"));
        assert!(!html.contains("SRX-RK1-"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
        assert!(!html.contains("<form"));
        assert!(!html.contains("<button"));

        let airgap_html = render_identity_detail_card_html(EgressTier::AirgapLocal, false, &detail);
        assert!(airgap_html.contains("ID:LOCAL-ONLY"));
        assert!(airgap_html.contains("Airgap Local-Only"));

        let kiosk_html = render_identity_detail_card_html(EgressTier::LanVpnMesh, true, &detail);
        assert!(kiosk_html.contains("V0 Appearance &amp; Wallboard"));
        assert!(kiosk_html.contains("kiosk mode"));
        assert!(!kiosk_html.contains("macbook-studio"));
        assert!(!kiosk_html.contains("idp.example.com"));
        assert!(!kiosk_html.contains("work-eu"));
        assert!(!kiosk_html.contains("Secrets"));

        let daemon = DaemonSnapshot {
            identity_view: detail.status.clone(),
            identity_detail: detail,
            ..DaemonSnapshot::default()
        };
        let board = WorkspacePlanBoard::default();
        let tv_html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::LanVpnMesh,
            workspace_label: "tv-demo",
            active_sessions: 1,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(!tv_html.contains("macbook-studio"));
        assert!(!tv_html.contains("idp.example.com"));
        assert!(!tv_html.contains("work-eu"));
        assert!(!tv_html.contains("srx-identity-detail"));
        assert!(!tv_html.contains("srx-identity-controls"));

        let mut kiosk_sess = sample_session();
        kiosk_sess.role = "KioskViewer".to_owned();
        let probe = PolicyProbeInput::default();
        let kiosk_ws_html = render_workspace_page_for_view(
            &WorkspaceView {
                egress: EgressTier::LanVpnMesh,
                session: &kiosk_sess,
                active_sessions: 1,
                workspace_label: "tv-demo",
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
                browser_snapshot: None,
            },
            "threads",
        );
        assert!(kiosk_ws_html.contains("ID:2D+PQ"));
        assert!(!kiosk_ws_html.contains("work-eu"));
        assert!(!kiosk_ws_html.contains("1 fed"));
        assert!(!kiosk_ws_html.contains("1 prof"));
        assert!(!kiosk_ws_html.contains("srx-identity-controls"));
        assert!(!kiosk_ws_html.to_ascii_lowercase().contains("<script"));
        assert!(!kiosk_ws_html.to_ascii_lowercase().contains("style=\""));
        assert!(!kiosk_ws_html.contains("SRX-RK1-"));
    }

    #[test]
    fn identity_operator_controls_enforce_rbac_airgap_and_zero_js() {
        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 1,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        let dev_hex = "11".repeat(32);
        let fed_hex = "22".repeat(32);
        let devices = srx_proto::IdDeviceListResp {
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            devices: vec![srx_proto::IdDeviceRecord {
                node_id_hex: dev_hex.clone(),
                device_label: "mac-studio".to_owned(),
                surface_kind: srx_proto::SurfaceKind::DesktopGui,
                vault_mask: 0b1_1111,
                role: srx_proto::SignerRole::DeviceAdmin,
                revoked: false,
            }],
        };
        let fed = srx_proto::IdFederationListResp {
            bindings: vec![srx_proto::FederatedAttestationRecord {
                attestation_id_hex: fed_hex.clone(),
                kind: srx_proto::FederationKind::OidcJwks,
                issuer: "https://idp.example.com".to_owned(),
                subject: "alice@example.com".to_owned(),
                audience: "sharbh".to_owned(),
                jwks_kid: "kid-1".to_owned(),
                did_web: None,
                issued_ns: 1,
                expires_ns: 2,
                revoked: false,
            }],
        };
        let detail = IdentityDetailView::from_responses(
            &status,
            Some(EgressTier::LanVpnMesh),
            Some(&devices),
            Some(&fed),
            None,
        );

        assert!(
            render_identity_operator_controls_html(
                EgressTier::LanVpnMesh,
                false,
                "tok",
                ".",
                &detail,
            )
            .is_empty()
        );
        assert!(
            render_identity_operator_controls_html(
                EgressTier::LanVpnMesh,
                true,
                "tok",
                ".",
                &IdentityDetailView::inactive(),
            )
            .is_empty()
        );
        assert!(
            render_identity_operator_controls_html(
                EgressTier::LanVpnMesh,
                true,
                "tok",
                ".",
                &detail.for_kiosk(),
            )
            .is_empty()
        );

        let html = render_identity_operator_controls_html(
            EgressTier::AirgapLocal,
            true,
            "tok-1",
            ".",
            &detail,
        );
        assert!(html.contains("id=\"srx-identity-controls\""));
        assert!(html.contains("Airgap Local-Only"));
        assert!(html.contains("/workspace/daemon/identity/device/add"));
        assert!(html.contains("/workspace/daemon/identity/device/revoke"));
        assert!(html.contains("/workspace/daemon/identity/link-tv"));
        assert!(html.contains("/workspace/daemon/identity/federation/revoke"));
        assert!(html.contains(&dev_hex));
        assert!(html.contains(&fed_hex));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.to_ascii_lowercase().contains("style=\""));
        assert!(!html.contains("SRX-RK1-"));
    }

    #[test]
    fn workspace_renders_zero_js_quota_pill_and_pool_card() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            connected: true,
            quota_summary: Some(srx_proto::QuotaSummaryResp {
                quota_revision: 7,
                active_provider: Some("openai".to_owned()),
                active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
                quarantined_accounts: 0,
                draining_accounts: 1,
                windows: vec![srx_proto::QuotaWindowStatusDto {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work-seat".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: true,
                    limit_requests: Some(100),
                    remaining_requests: Some(25),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(25_000),
                    reset_at_ns: None,
                    staleness_ms: 42,
                    updated_ns: 1_000,
                }],
            }),
            pool_status: Some(srx_proto::PoolStatusResp {
                quota_revision: 7,
                accounts: vec![srx_proto::PoolAccountStatusDto {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work-seat".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "active".to_owned(),
                    draining: true,
                    reason_code: None,
                    consecutive_faults: 1,
                    weight: 100,
                    token_epoch: 3,
                    cooldown_until_ns: None,
                    updated_ns: 1_000,
                }],
                session_overrides: Vec::new(),
            }),
            ..DaemonSnapshot::default()
        };
        let html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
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
            browser_snapshot: None,
        });
        assert!(html.contains("data-quota-pill=\"true\""));
        assert!(html.contains("Measured"));
        assert!(html.contains("25% left"));
        assert!(html.contains("Subscription Quota &amp; Account Pool"));
        assert!(html.contains("/workspace/daemon/pool/action"));
        assert!(html.contains("a1b2c3d4e5f6"));
        assert!(html.contains("value=\"set_ring\""));
        assert!(html.contains("name=\"trust_ring\""));
        assert!(html.contains("Set Ring"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
    }

    #[test]
    fn open_file_media_and_svg_render_safe_container_notices() {
        assert_eq!(
            binary_file_preview_notice("assets/shot.png", 1024),
            "Raster image (1024 B) — fetch authenticated preview via GET /api/v1/media/blob?path=assets/shot.png"
        );
        assert_eq!(
            binary_file_preview_notice("icons/logo.svgz", 200),
            "SVG vector (200 B) — inline rendering disabled"
        );
        assert_eq!(
            binary_file_preview_notice("audio/clip.mp3", 4096),
            "Audio container (4096 B) — metadata only (open externally)"
        );
        assert_eq!(
            binary_file_preview_notice("video/demo.mp4", 8192),
            "Video container (8192 B) — metadata only (open externally)"
        );
        assert_eq!(
            binary_file_preview_notice("pkg/mod.wasm", 512),
            "Binary file (512 B) — preview skipped"
        );

        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let daemon = DaemonSnapshot::default();
        let probe = PolicyProbeInput::default();

        let png_view = WorkspaceFileView {
            rel_path: "assets/shot.png".to_owned(),
            size_bytes: 1024,
            truncated: false,
            is_binary: true,
            media_summary: None,
            lines: Vec::new(),
        };
        let png_html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: Some(&png_view),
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
            browser_snapshot: None,
        });
        assert!(png_html.contains("Raster image (1024 B)"));
        assert!(png_html.contains("/api/v1/media/blob?path=assets/shot.png"));
        assert!(!png_html.contains("<script"));
        assert!(!png_html.contains("style=\""));
        assert!(!png_html.contains("blob:"));

        let svg_view = WorkspaceFileView {
            rel_path: "icons/logo.svg".to_owned(),
            size_bytes: 36,
            truncated: false,
            is_binary: false,
            media_summary: None,
            lines: vec!["<svg><script>alert(1)</script></svg>".to_owned()],
        };
        let svg_html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: Some(&svg_view),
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
            browser_snapshot: None,
        });
        assert!(svg_html.contains("SVG source only"));
        assert!(!svg_html.contains("<script"));
        assert!(!svg_html.contains("<svg>"));
        assert!(!svg_html.contains("style=\""));
    }

    #[test]
    fn quota_pool_card_shows_exhaustion_banner_fault_reason_cooldown_undrain_and_test_restore() {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_750_000_000_000_000_000i64);
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            quota_summary: Some(srx_proto::QuotaSummaryResp {
                quota_revision: 9,
                active_provider: Some("openai".to_owned()),
                active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
                quarantined_accounts: 1,
                draining_accounts: 1,
                windows: vec![srx_proto::QuotaWindowStatusDto {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work-seat".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: true,
                    limit_requests: Some(100),
                    remaining_requests: Some(0),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(0),
                    reset_at_ns: Some(now_ns + 900_000_000_000),
                    staleness_ms: 42,
                    updated_ns: now_ns,
                }],
            }),
            pool_status: Some(srx_proto::PoolStatusResp {
                quota_revision: 9,
                accounts: vec![
                    srx_proto::PoolAccountStatusDto {
                        account_fp: "a1b2c3d4e5f6".to_owned(),
                        provider: "openai".to_owned(),
                        handle_label: "work-seat".to_owned(),
                        auth_kind: "oauth".to_owned(),
                        trust_ring: "org_zdr".to_owned(),
                        status: "cooldown".to_owned(),
                        draining: true,
                        reason_code: Some("429_<script>alert(1)</script>".to_owned()),
                        consecutive_faults: 2,
                        weight: 100,
                        token_epoch: 3,
                        cooldown_until_ns: Some(now_ns + 600_000_000_000),
                        updated_ns: now_ns,
                    },
                    srx_proto::PoolAccountStatusDto {
                        account_fp: "b2c3d4e5f601".to_owned(),
                        provider: "openai".to_owned(),
                        handle_label: "team-seat".to_owned(),
                        auth_kind: "oauth".to_owned(),
                        trust_ring: "org_zdr".to_owned(),
                        status: "quarantined".to_owned(),
                        draining: false,
                        reason_code: Some("403_revoked".to_owned()),
                        consecutive_faults: 3,
                        weight: 100,
                        token_epoch: 1,
                        cooldown_until_ns: None,
                        updated_ns: now_ns,
                    },
                ],
                session_overrides: Vec::new(),
            }),
            ..DaemonSnapshot::default()
        };
        let html = render_quota_pool_card(&daemon, "tok123", "", true);
        assert!(html.contains("data-quota-exhausted=\"true\""));
        assert!(html.contains("All 2 accounts unavailable"));
        assert!(html.contains("429_&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("value=\"undrain\""));
        assert!(html.contains("Undrain"));
        assert!(html.contains("Test &amp; Restore"));
        assert!(html.contains("data-quota-window=\"true\""));
        assert!(html.contains("Faults: 2/3"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));

        // Elapsed cooldown account recovers to healthy (badge-ok) and clears exhaustion banner.
        let recovered_daemon = DaemonSnapshot {
            pool_status: Some(srx_proto::PoolStatusResp {
                quota_revision: 10,
                accounts: vec![srx_proto::PoolAccountStatusDto {
                    status: "cooldown".to_owned(),
                    draining: false,
                    cooldown_until_ns: Some(now_ns - 1_000),
                    consecutive_faults: 0,
                    reason_code: None,
                    ..daemon
                        .pool_status
                        .as_ref()
                        .unwrap_or_else(|| panic!("expected pool status"))
                        .accounts[0]
                        .clone()
                }],
                session_overrides: Vec::new(),
            }),
            ..DaemonSnapshot::default()
        };
        let rec_html = render_quota_pool_card(&recovered_daemon, "tok123", "", true);
        assert!(!rec_html.contains("data-quota-exhausted=\"true\""));
        assert!(rec_html.contains("badge-ok"));
        assert!(rec_html.contains(">healthy / nominal<"));
        assert!(!rec_html.contains("Cooldown:"));

        let mut scoped_daemon = recovered_daemon;
        scoped_daemon
            .chat_sessions
            .push(srx_proto::ChatSessionRecord {
                session_id: "sess-web-1".to_owned(),
                parent_session_id: None,
                repo_id: "repo-1".to_owned(),
                title: "Main".to_owned(),
                agent_mode: "Build".to_owned(),
                autonomy_mode: "supervised".to_owned(),
                sandbox_tier: "standard".to_owned(),
                egress_tier: "AirgapLocal".to_owned(),
                tainted: false,
                archived: false,
                created_ns: now_ns,
                updated_ns: now_ns,
                worktree_id: None,
                terminal_session_id: None,
                browser_profile_id: None,
            });
        let scoped_html = render_quota_pool_card(&scoped_daemon, "tok123", "", true);
        assert!(scoped_html.contains("name=\"session_id\" value=\"sess-web-1\""));
        assert!(scoped_html.contains("name=\"scope\""));
        assert!(scoped_html.contains("value=\"pin_thread\""));
        assert!(scoped_html.contains("value=\"next_turn\""));
        assert!(!scoped_html.contains("data-pool-override=\"true\""));
        assert!(!scoped_html.contains("value=\"unpin\""));
        assert!(!scoped_html.contains("<script"));
        assert!(!scoped_html.contains("style=\""));

        // Active pin_thread override renders badge + operator-only Unpin form; viewer sees badge only.
        if let Some(p) = scoped_daemon.pool_status.as_mut() {
            p.session_overrides.push(srx_proto::PoolSessionOverrideDto {
                session_id: "sess-web-1".to_owned(),
                provider: "openai".to_owned(),
                account_fp: "a1b2c3d4e5f6".to_owned(),
                scope: "pin_thread".to_owned(),
            });
        }
        let pinned_op = render_quota_pool_card(&scoped_daemon, "tok123", "", true);
        assert!(pinned_op.contains("data-pool-override=\"true\""));
        assert!(pinned_op.contains("Pinned: This thread"));
        assert!(pinned_op.contains("value=\"unpin\">Unpin</button>"));
        assert!(!pinned_op.contains("<script"));
        assert!(!pinned_op.contains("style=\""));

        let pinned_viewer = render_quota_pool_card(&scoped_daemon, "tok123", "", false);
        assert!(pinned_viewer.contains("data-pool-override=\"true\""));
        assert!(pinned_viewer.contains("Pinned: This thread"));
        assert!(!pinned_viewer.contains("value=\"unpin\""));

        // next_turn scope renders Queued: Next turn badge.
        if let Some(p) = scoped_daemon.pool_status.as_mut() {
            p.session_overrides[0].scope = "next_turn".to_owned();
        }
        let queued_op = render_quota_pool_card(&scoped_daemon, "tok123", "", true);
        assert!(queued_op.contains("Queued: Next turn"));
        assert!(queued_op.contains("value=\"unpin\">Unpin</button>"));

        // Verify page-level render also omits raw script tags and inline styles.
        let page = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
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
            browser_snapshot: None,
        });
        assert!(page.contains("data-quota-exhausted=\"true\""));
        assert!(!page.contains("<script"));
        assert!(!page.contains("style=\""));
    }

    #[test]
    fn quota_pill_respects_toggle_exhaustion_and_tv_wallboard_read_only() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_750_000_000_000_000_000i64);
        let base_quota = srx_proto::QuotaSummaryResp {
            quota_revision: 5,
            active_provider: Some("anthropic".to_owned()),
            active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "anthropic".to_owned(),
                handle_label: "work-main".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(20),
                remaining_requests: Some(5),
                limit_tokens: None,
                remaining_tokens: None,
                reset_at_ns: Some(now_ns + 600_000_000_000),
                staleness_ms: 42,
                updated_ns: now_ns,
            }],
        };
        let exhausted_pool = srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "anthropic".to_owned(),
                handle_label: "work-main".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "cooldown".to_owned(),
                draining: false,
                reason_code: Some("429_rate_limit".to_owned()),
                consecutive_faults: 2,
                weight: 100,
                token_epoch: 2,
                cooldown_until_ns: Some(now_ns + 600_000_000_000),
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        };

        // Toggle off hides the pill in both workspace topbar and TV wallboard.
        let hidden_daemon = DaemonSnapshot {
            connected: true,
            quota_summary: Some(base_quota.clone()),
            pool_status: Some(exhausted_pool.clone()),
            antigravity_settings: Some(srx_proto::AntigravitySettingsDto {
                show_byo_quota_telemetry: false,
                ..srx_proto::AntigravitySettingsDto::default()
            }),
            ..DaemonSnapshot::default()
        };
        assert_eq!(render_quota_pill_html(&hidden_daemon, false), "");
        assert_eq!(render_quota_pill_html(&hidden_daemon, true), "");
        let hidden_tv = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::LanVpnMesh,
            plan_board: &board,
            active_sessions: 1,
            workspace_label: "sharbh",
            daemon: &hidden_daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(!hidden_tv.contains("data-quota-pill=\"true\""));
        assert!(!hidden_tv.contains("<form"));
        assert!(!hidden_tv.contains("<script"));
        assert!(!hidden_tv.contains("style=\""));

        // Exhausted pool surfaces badge-bad pill on both workspace topbar and TV wallboard.
        let exhausted_daemon = DaemonSnapshot {
            connected: true,
            quota_summary: Some(base_quota.clone()),
            pool_status: Some(exhausted_pool),
            antigravity_settings: Some(srx_proto::AntigravitySettingsDto {
                show_byo_quota_telemetry: true,
                ..srx_proto::AntigravitySettingsDto::default()
            }),
            ..DaemonSnapshot::default()
        };
        let page = render_workspace_page(&WorkspaceView {
            egress: EgressTier::LanVpnMesh,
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
            daemon: &exhausted_daemon,
            active_session_output: None,
            worktree_diff: None,
            audit_events: &[],
            probe_form: &probe,
            decision: None,
            minted_invite: None,
            notice: None,
            browser_snapshot: None,
        });
        assert!(page.contains("badge badge-bad\" data-quota-pill=\"true\""));
        assert!(page.contains("Quota Exhausted: All 1 accounts unavailable"));
        assert!(!page.contains("<script"));
        assert!(!page.contains("style=\""));

        let tv_html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::LanVpnMesh,
            plan_board: &board,
            active_sessions: 1,
            workspace_label: "sharbh",
            daemon: &exhausted_daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(tv_html.contains("badge badge-bad\" data-quota-pill=\"true\""));
        assert!(tv_html.contains("Quota Exhausted: All 1 accounts unavailable"));
        assert!(!tv_html.contains("<form"));
        assert!(!tv_html.contains("<script"));
        assert!(!tv_html.contains("style=\""));

        // Healthy window shows active usage percentage and measurement label.
        let healthy_daemon = DaemonSnapshot {
            connected: true,
            quota_summary: Some(srx_proto::QuotaSummaryResp {
                windows: vec![
                    srx_proto::QuotaWindowStatusDto {
                        window_kind: "burst".to_owned(),
                        source: "local_ledger".to_owned(),
                        limit_requests: None,
                        remaining_requests: None,
                        limit_tokens: None,
                        remaining_tokens: None,
                        updated_ns: 9_999,
                        ..base_quota.windows[0].clone()
                    },
                    srx_proto::QuotaWindowStatusDto {
                        handle_label: "ghp_123456789012345678901234567890123456".to_owned(),
                        ..base_quota.windows[0].clone()
                    },
                ],
                ..base_quota
            }),
            ..DaemonSnapshot::default()
        };
        let healthy_tv_pill = render_quota_pill_html(&healthy_daemon, true);
        assert!(healthy_tv_pill.contains("25% left (Measured)"));
        assert!(!healthy_tv_pill.contains("ghp_123456789012345678901234567890123456"));
        assert!(!healthy_tv_pill.contains("<script"));
        assert!(!healthy_tv_pill.contains("style=\""));

        // Expired 0/100 window shows "reset" / "reset (awaiting sync)" instead of stale 0%.
        let expired_daemon = DaemonSnapshot {
            connected: true,
            quota_summary: Some(srx_proto::QuotaSummaryResp {
                windows: vec![srx_proto::QuotaWindowStatusDto {
                    remaining_requests: Some(0),
                    limit_requests: Some(100),
                    reset_at_ns: Some(1_000),
                    ..healthy_daemon
                        .quota_summary
                        .as_ref()
                        .unwrap_or_else(|| panic!("expected healthy summary"))
                        .windows[1]
                        .clone()
                }],
                ..healthy_daemon
                    .quota_summary
                    .clone()
                    .unwrap_or_else(|| panic!("expected healthy summary"))
            }),
            pool_status: Some(srx_proto::PoolStatusResp {
                quota_revision: 1,
                accounts: Vec::new(),
                session_overrides: Vec::new(),
            }),
            ..DaemonSnapshot::default()
        };
        let expired_pill = render_quota_pill_html(&expired_daemon, false);
        assert!(expired_pill.contains("reset (Measured)"));
        assert!(!expired_pill.contains("0% left"));
        assert!(!expired_pill.contains("<script"));
        assert!(!expired_pill.contains("style=\""));
        let expired_card = render_quota_pool_card(&expired_daemon, "tok123", "", true);
        assert!(expired_card.contains("reset (awaiting sync)"));
        assert!(expired_card.contains("<span class=\"badge\">reset</span>"));
        assert!(!expired_card.contains("0% (0/100)"));
        assert!(!expired_card.contains("<script"));
        assert!(!expired_card.contains("style=\""));
    }

    #[test]
    fn browser_navigate_form_uses_empty_default_not_example_com() {
        let daemon = DaemonSnapshot::default();
        let html = render_antigravity_workbench_html(
            &daemon,
            "tok-1",
            "",
            true,
            "local-model",
            "Closed",
            "request_review",
        );
        assert!(html.contains("/workspace/daemon/browser/navigate"));
        assert!(html.contains("name=\"url\" value=\"\""));
        assert!(!html.contains("value=\"https://example.com\""));
    }

    #[test]
    fn phase6_media_card_and_browser_snapshot_render_zero_js_and_zero_storage() {
        let sess = sample_session();
        let board = WorkspacePlanBoard::default();
        let daemon = DaemonSnapshot::default();
        let probe = PolicyProbeInput::default();
        let media_fv = crate::workspace::WorkspaceFileView {
            rel_path: "shots/demo.png".to_owned(),
            size_bytes: 1_024,
            truncated: false,
            is_binary: true,
            media_summary: Some(crate::workspace::MediaSummaryView {
                format: "PNG".to_owned(),
                dimensions: Some((800, 600)),
                within_cap: true,
                is_raster: true,
            }),
            lines: Vec::new(),
        };
        let snap = srx_proto::BrowserSnapshotPayload {
            profile: "default".to_owned(),
            frame_epoch: 7,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            elements: vec![srx_proto::BrowserElementRefDto {
                handle: "@e1".to_owned(),
                frame_epoch: 7,
                role: "button".to_owned(),
                accessible_name: "Submit".to_owned(),
            }],
        };
        let html = render_workspace_page(&WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &sess,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "",
            entries: &[],
            open_file: Some(&media_fv),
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
            browser_snapshot: Some(&snap),
        });
        assert!(html.contains("srx-media-thumb"));
        assert!(html.contains("800x600 px"));
        assert!(html.contains("/api/v1/media/blob?path=shots/demo.png"));
        assert!(html.contains("action=\"/workspace/daemon/media/preview\""));
        assert!(html.contains("data-browser-snapshot=\"true\""));
        assert!(html.contains("@e1"));
        assert!(html.contains("action=\"/workspace/daemon/browser/act\""));
        assert!(html.contains("action=\"/workspace/daemon/browser/add-to-chat\""));
        assert!(html.contains("action=\"/workspace/daemon/browser/history\""));
        assert!(html.contains("action=\"/workspace/daemon/browser/close\""));
        assert!(html.contains("action=\"/workspace/daemon/design/overlay\""));
        assert!(html.contains("name=\"work_mode\""));
        assert!(html.contains("name=\"browser_tab_muted\""));
        assert!(!html.contains("<script"));
        assert!(!html.contains(concat!("local", "Storage")));
        assert!(!html.contains(concat!("session", "Storage")));
    }
}

fn binary_file_preview_notice(rel_path: &str, size_bytes: u64) -> String {
    let ext = rel_path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("png" | "jpg" | "jpeg" | "webp") => format!(
            "Raster image ({size_bytes} B) — fetch authenticated preview via GET /api/v1/media/blob?path={rel_path}"
        ),
        Some("svg" | "svgz") => format!("SVG vector ({size_bytes} B) — inline rendering disabled"),
        Some("mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "opus") => {
            format!("Audio container ({size_bytes} B) — metadata only (open externally)")
        }
        Some("mp4" | "webm" | "mov" | "mkv" | "avi" | "m4v") => {
            format!("Video container ({size_bytes} B) — metadata only (open externally)")
        }
        _ => format!("Binary file ({size_bytes} B) — preview skipped"),
    }
}

fn format_duration_remaining(target_ns: i64, now_ns: i64) -> Option<String> {
    srx_proto::format_quota_duration_remaining(target_ns, now_ns)
}

fn pool_exhaustion_summary(
    pool: &srx_proto::PoolStatusResp,
    summary: Option<&srx_proto::QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    srx_proto::format_pool_exhaustion_summary(pool, summary, now_ns)
}

fn render_quota_pill_html(daemon: &DaemonSnapshot, tv_kiosk: bool) -> String {
    if daemon
        .antigravity_settings
        .as_ref()
        .is_some_and(|s| !s.show_byo_quota_telemetry)
    {
        return String::new();
    }
    let Some(q) = daemon.quota_summary.as_ref() else {
        return String::new();
    };
    let sys_now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    let latest_updated_ns = q
        .windows
        .iter()
        .map(|w| w.updated_ns)
        .chain(
            daemon
                .pool_status
                .iter()
                .flat_map(|p| p.accounts.iter().map(|a| a.updated_ns)),
        )
        .max()
        .unwrap_or(0);
    let now_ns = sys_now_ns.max(latest_updated_ns);
    let exhausted_msg = daemon
        .pool_status
        .as_ref()
        .and_then(|pool| pool_exhaustion_summary(pool, Some(q), now_ns));
    let active_win = srx_proto::select_active_quota_window(q);
    let active_win_detail = active_win.map(|w| {
        let pct_part = if srx_proto::is_quota_window_expired(w, now_ns) {
            "reset".to_owned()
        } else {
            match (w.remaining_requests, w.limit_requests) {
                (Some(rem), Some(lim)) if lim > 0 => {
                    let pct = (rem.saturating_mul(100)) / lim;
                    format!("{pct}% left")
                }
                _ => match (w.remaining_tokens, w.limit_tokens) {
                    (Some(rem), Some(lim)) if lim > 0 => {
                        let pct = (rem.saturating_mul(100)) / lim;
                        format!("{pct}% tok")
                    }
                    _ => "tracking".to_owned(),
                },
            }
        };
        let src = match w.source.as_str() {
            "official_header" => "Measured",
            "reconciled" => "Reconciled",
            _ => "Estimated",
        };
        (w, pct_part, src)
    });
    let (cls, raw_text) = if let Some(msg) = exhausted_msg {
        let text = match active_win_detail {
            Some((_, pct_part, src)) => format!("Quota Exhausted: {msg} · {pct_part} ({src})"),
            None => format!("Quota Exhausted: {msg}"),
        };
        ("badge badge-bad", text)
    } else if q.quarantined_accounts > 0 {
        (
            "badge badge-bad",
            format!(
                "Quota Alert: {} quarantined / {} draining",
                q.quarantined_accounts, q.draining_accounts
            ),
        )
    } else if let Some((w, pct_part, src)) = active_win_detail {
        let badge_cls = if w.draining || q.draining_accounts > 0 {
            "badge badge-warn"
        } else {
            "badge"
        };
        (
            badge_cls,
            format!("Quota {}: {pct_part} ({src})", w.handle_label),
        )
    } else {
        (
            if q.draining_accounts > 0 {
                "badge badge-warn"
            } else {
                "badge"
            },
            format!(
                "Quota: {} windows (rev {})",
                q.windows.len(),
                q.quota_revision
            ),
        )
    };
    let text = if tv_kiosk {
        TvSanitizedView::new("quota", raw_text, TV_OVERSCAN_PERCENT as u8, 0, None).status_badge
    } else {
        raw_text
    };
    format!(
        "<span class=\"{cls}\" data-quota-pill=\"true\">{}</span>",
        html_escape(&text)
    )
}

fn render_host_discovery_card(
    daemon: &DaemonSnapshot,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let Some(snap) = daemon.host_discovery.as_ref() else {
        return String::new();
    };
    let d = &snap.defaults;
    let git_label = match (d.git_user_name.as_deref(), d.git_user_email.as_deref()) {
        (Some(name), Some(email)) => format!("{name} <{email}>"),
        (Some(name), None) => name.to_owned(),
        (None, Some(email)) => email.to_owned(),
        (None, None) => "none".to_owned(),
    };
    let mut defaults_rows = format!(
        "<div class=\"audit-row\"><span class=\"badge\">Stage: {}</span>\
<span class=\"badge\">Epoch: {}</span>\
<span class=\"badge\">PATH: {}</span>\
<span class=\"badge\">SSH keys: {}</span>\
<span class=\"badge\">Git: {}</span></div>",
        html_escape(&format!("{:?}", snap.probe_stage)),
        snap.discovery_epoch,
        d.path_entries.len(),
        d.ssh_pub_keys.len(),
        html_escape(&git_label),
    );
    for hint in d.proxy_hints.iter().take(6) {
        let stripped = if hint.credentials_stripped {
            " <span class=\"badge\">creds stripped</span>"
        } else {
            ""
        };
        defaults_rows.push_str(&format!(
            "<div class=\"audit-row\"><span>{}: {}</span>{stripped}</div>",
            html_escape(&hint.env_key),
            html_escape(&hint.redacted_url),
        ));
    }
    let mut account_rows = String::new();
    let mut has_active = false;
    for acct in snap.accounts.iter().take(16) {
        if matches!(
            acct.observed,
            srx_proto::ObservedState::ActiveLocal | srx_proto::ObservedState::Promoted
        ) && acct.verdict == srx_proto::PolicyVerdict::Allowed
        {
            has_active = true;
        }
        let usage = if acct.usage_source.is_empty() {
            "none"
        } else {
            acct.usage_source.as_str()
        };
        account_rows.push_str(&format!(
            "<div class=\"audit-row\"><span>{} ({})</span>\
<span class=\"badge\">{}</span>\
<span class=\"badge\">{}</span>\
<span class=\"badge\">usage: {}</span></div>",
            html_escape(&acct.provider),
            html_escape(&acct.account_fp),
            html_escape(&format!("{:?}", acct.observed)),
            html_escape(&format!("{:?}", acct.verdict)),
            html_escape(usage),
        ));
    }
    if !has_active {
        account_rows.push_str(
            "<div class=\"audit-row\" data-host-discovery-recovery=\"true\">\
<span class=\"badge\">No active accounts detected. Run srx auth activate or srx wrap.</span></div>",
        );
    }
    let rescan_form = if is_operator {
        format!(
            "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/host-discovery/rescan\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Rescan host accounts</button></form>"
        )
    } else {
        String::new()
    };
    let usage_section = match daemon.host_usage_rollup.as_ref() {
        Some(ur) if !ur.enabled => "<h4 data-host-usage-rollup=\"true\">Offline Usage Rollups</h4>\
<div class=\"audit-list\"><div class=\"audit-row\"><span class=\"badge\">\
Disabled (run srx auth usage --enable or set [host_discovery].allow_session_usage_scan = true)</span></div></div>"
            .to_owned(),
        Some(ur) => {
            let mut rows = String::new();
            if ur.providers.is_empty() {
                rows.push_str(
                    "<div class=\"audit-row\"><span class=\"badge\">No local session usage logs found</span></div>",
                );
            } else {
                for p in &ur.providers {
                    rows.push_str(&format!(
                        "<div class=\"audit-row\"><span>{} ({})</span>\
<span class=\"badge\">Estimated</span>\
<span class=\"badge\">reqs: {}</span>\
<span class=\"badge\">today: {}/{}</span>\
<span class=\"badge\">7d: {}/{}</span>\
<span class=\"badge\">30d: {}/{}</span></div>",
                        html_escape(&p.provider),
                        html_escape(&p.source_kind),
                        p.request_count,
                        p.today_input_tokens,
                        p.today_output_tokens,
                        p.last_7d_input_tokens,
                        p.last_7d_output_tokens,
                        p.last_30d_input_tokens,
                        p.last_30d_output_tokens,
                    ));
                }
            }
            let models_html = if ur.models.is_empty() {
                String::new()
            } else {
                let mut mrows = String::new();
                for m in ur.models.iter().take(8) {
                    mrows.push_str(&format!(
                        "<div class=\"audit-row\"><span>{}/{}</span>\
<span class=\"badge\">reqs: {}</span>\
<span class=\"badge\">in/out: {}/{}</span>\
<span class=\"badge\">cache: {}/{}</span>\
<span class=\"badge\">reason: {}</span></div>",
                        html_escape(&m.provider),
                        html_escape(&m.model),
                        m.request_count,
                        m.input_tokens,
                        m.output_tokens,
                        m.cache_read_tokens,
                        m.cache_write_tokens,
                        m.reasoning_tokens,
                    ));
                }
                format!(
                    "<h5 data-host-usage-models=\"true\">Top Models (Estimated)</h5>\
<div class=\"audit-list\">{mrows}</div>"
                )
            };
            let usage_rescan = if is_operator {
                format!(
                    "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/host-discovery/usage/rescan\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<button class=\"btn\" type=\"submit\">Rescan usage rollups</button></form>"
                )
            } else {
                String::new()
            };
            format!(
                "<h4 data-host-usage-rollup=\"true\">Offline Usage Rollups (Estimated)</h4>\
<div class=\"audit-list\">{rows}</div>{models_html}{usage_rescan}"
            )
        }
        None => String::new(),
    };
    format!(
        "<section class=\"card card-spacer\" data-host-discovery-card=\"true\">\
<h4>Shadow Defaults (HostDetected)</h4>\
<div class=\"audit-list\">{defaults_rows}</div>\
<h4>Detected Accounts (Live Inventory)</h4>\
<div class=\"audit-list\">{account_rows}</div>\
{rescan_form}{usage_section}</section>"
    )
}

fn render_quota_pool_card(
    daemon: &DaemonSnapshot,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let Some(pool) = daemon.pool_status.as_ref() else {
        return String::new();
    };
    let sys_now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    let latest_updated_ns = daemon
        .quota_summary
        .as_ref()
        .into_iter()
        .flat_map(|q| q.windows.iter().map(|w| w.updated_ns))
        .chain(pool.accounts.iter().map(|a| a.updated_ns))
        .max()
        .unwrap_or(0);
    let now_ns = sys_now_ns.max(latest_updated_ns);

    let mut rows = String::new();
    if let Some(msg) = pool_exhaustion_summary(pool, daemon.quota_summary.as_ref(), now_ns) {
        let msg_esc = html_escape(&msg);
        rows.push_str(&format!(
            "<div class=\"audit-row\" data-quota-exhausted=\"true\"><span class=\"badge badge-bad\">{msg_esc}</span></div>"
        ));
    }
    if let Some(q) = daemon.quota_summary.as_ref() {
        for w in q.windows.iter().take(6) {
            let prov = html_escape(&w.provider);
            let label = html_escape(&w.handle_label);
            let fp = html_escape(&w.account_fp);
            let kind = html_escape(&w.window_kind);
            let src = match w.source.as_str() {
                "official_header" => "Measured",
                "reconciled" => "Reconciled",
                _ => "Estimated",
            };
            let expired = srx_proto::is_quota_window_expired(w, now_ns);
            let pct_txt = if expired {
                "reset (awaiting sync)".to_owned()
            } else {
                match (w.remaining_requests, w.limit_requests) {
                    (Some(rem), Some(lim)) if lim > 0 => {
                        let pct = (rem.saturating_mul(100)) / lim;
                        format!("{pct}% ({rem}/{lim})")
                    }
                    _ => match (w.remaining_tokens, w.limit_tokens) {
                        (Some(rem), Some(lim)) if lim > 0 => {
                            let pct = (rem.saturating_mul(100)) / lim;
                            format!("{pct}% tok")
                        }
                        _ => "tracking".to_owned(),
                    },
                }
            };
            let reset_badge = if expired {
                "<span class=\"badge\">reset</span>".to_owned()
            } else {
                w.reset_at_ns
                    .and_then(|t| format_duration_remaining(t, now_ns))
                    .map(|eta| {
                        format!(
                            "<span class=\"badge\">resets in {}</span>",
                            html_escape(&eta)
                        )
                    })
                    .unwrap_or_default()
            };
            rows.push_str(&format!(
                "<div class=\"audit-row\" data-quota-window=\"true\">\
<span class=\"badge\">{prov}</span>\
<span class=\"badge\">{label} ({fp})</span>\
<span class=\"badge\">{kind}</span>\
<span class=\"badge\">{pct_txt}</span>\
<span class=\"badge\">{src} · {}ms</span>\
{reset_badge}\
</div>",
                w.staleness_ms
            ));
        }
    }
    for acct in &pool.accounts {
        let prov = html_escape(&acct.provider);
        let label = html_escape(&acct.handle_label);
        let fp = html_escape(&acct.account_fp);
        let ring = html_escape(&acct.trust_ring);
        let eff_status = srx_proto::effective_pool_account_status(acct, now_ns);
        let status = html_escape(eff_status);
        let drain_lbl = if acct.draining { "draining" } else { "nominal" };
        let status_cls = match eff_status {
            "quarantined" => "badge badge-bad",
            "cooldown" | "reauth_required" | "auth_expired" => "badge badge-warn",
            _ if acct.draining => "badge badge-warn",
            _ => "badge badge-ok",
        };
        let reason_badge = acct
            .reason_code
            .as_deref()
            .filter(|r| !r.is_empty())
            .map(|r| format!("<span class=\"badge badge-warn\">{}</span>", html_escape(r)))
            .unwrap_or_default();
        let cooldown_badge = acct
            .cooldown_until_ns
            .and_then(|cd| format_duration_remaining(cd, now_ns))
            .map(|eta| {
                format!(
                    "<span class=\"badge badge-warn\">Cooldown: {}</span>",
                    html_escape(&eta)
                )
            })
            .unwrap_or_default();
        let (drain_val, drain_btn_lbl) = if acct.draining {
            ("undrain", "Undrain")
        } else {
            ("drain", "Drain")
        };
        let reset_btn_lbl =
            if !matches!(eff_status, "active" | "healthy") || acct.consecutive_faults > 0 {
                "Test &amp; Restore"
            } else {
                "Reset"
            };
        let active_sid = daemon
            .chat_sessions
            .first()
            .map(|s| s.session_id.as_str())
            .filter(|s| !s.is_empty());
        let active_override = active_sid.and_then(|sid| {
            pool.session_overrides.iter().find(|ov| {
                ov.session_id == sid
                    && ov.provider.eq_ignore_ascii_case(&acct.provider)
                    && ov.account_fp == acct.account_fp
            })
        });
        let override_badge = active_override
            .map(|ov| {
                let lbl = if ov.scope == "next_turn" {
                    "Queued: Next turn"
                } else {
                    "Pinned: This thread"
                };
                format!("<span class=\"badge badge-warn\" data-pool-override=\"true\">{lbl}</span>")
            })
            .unwrap_or_default();
        let actions = if is_operator {
            let mut ring_options = String::new();
            for candidate in ["local", "org_zdr", "personal", "mesh"] {
                let selected = if acct.trust_ring == candidate {
                    " selected"
                } else {
                    ""
                };
                ring_options.push_str(&format!(
                    "<option value=\"{candidate}\"{selected}>{candidate}</option>"
                ));
            }
            let switch_form = if let Some(sid) = active_sid {
                let sid_esc = html_escape(sid);
                format!(
                    "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pool/action\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"provider\" value=\"{prov}\">\
<input type=\"hidden\" name=\"account_fp\" value=\"{fp}\">\
<input type=\"hidden\" name=\"action\" value=\"switch\">\
<input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\">\
<select class=\"btn\" name=\"scope\" aria-label=\"Switch Scope\">\
<option value=\"default\" selected>Default</option>\
<option value=\"pin_thread\">This thread</option>\
<option value=\"next_turn\">Next turn</option>\
</select>\
<button class=\"btn\" type=\"submit\">Switch</button>\
</form>"
                )
            } else {
                format!(
                    "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pool/action\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"provider\" value=\"{prov}\">\
<input type=\"hidden\" name=\"account_fp\" value=\"{fp}\">\
<button class=\"btn\" type=\"submit\" name=\"action\" value=\"switch\">Switch</button>\
</form>"
                )
            };
            let unpin_form = match (active_override.is_some(), active_sid) {
                (true, Some(sid)) => {
                    let sid_esc = html_escape(sid);
                    format!(
                        "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pool/action\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"provider\" value=\"{prov}\">\
<input type=\"hidden\" name=\"account_fp\" value=\"{fp}\">\
<input type=\"hidden\" name=\"session_id\" value=\"{sid_esc}\">\
<button class=\"btn\" type=\"submit\" name=\"action\" value=\"unpin\">Unpin</button>\
</form>"
                    )
                }
                _ => String::new(),
            };
            format!(
                "<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pool/action\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"provider\" value=\"{prov}\">\
<input type=\"hidden\" name=\"account_fp\" value=\"{fp}\">\
<button class=\"btn\" type=\"submit\" name=\"action\" value=\"{drain_val}\">{drain_btn_lbl}</button>\
<button class=\"btn\" type=\"submit\" name=\"action\" value=\"reset\">{reset_btn_lbl}</button>\
</form>\
{switch_form}\
{unpin_form}\
<form class=\"btn-row\" method=\"post\" action=\"/workspace/daemon/pool/action\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"provider\" value=\"{prov}\">\
<input type=\"hidden\" name=\"account_fp\" value=\"{fp}\">\
<input type=\"hidden\" name=\"action\" value=\"set_ring\">\
<select class=\"btn\" name=\"trust_ring\" aria-label=\"Trust Ring\">{ring_options}</select>\
<button class=\"btn\" type=\"submit\">Set Ring</button>\
</form>"
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<div class=\"audit-row\">\
<span class=\"badge\">{prov}</span>\
<span class=\"badge\">{label} ({fp})</span>\
<span class=\"badge\">Ring: {ring}</span>\
<span class=\"{status_cls}\">{status} / {drain_lbl}</span>\
<span class=\"badge\">Faults: {}/3</span>\
{reason_badge}\
{cooldown_badge}\
{override_badge}\
{actions}\
</div>",
            acct.consecutive_faults
        ));
    }
    if rows.is_empty() {
        rows.push_str("<p class=\"badge\">No accounts registered in pool.</p>");
    }
    format!(
        "<section class=\"card card-spacer\" aria-label=\"Subscription Quota and Account Pool\">\
<h3>Subscription Quota &amp; Account Pool <span class=\"badge\">rev {}</span></h3>\
<div class=\"audit-list\">{rows}</div>\
</section>",
        pool.quota_revision
    )
}

/// Renders a `0 B JS` SSR `@eN` accessibility snapshot table with POST actions.
pub fn render_browser_snapshot_ssr_html(
    snap: &srx_proto::BrowserSnapshotPayload,
    tok: &str,
    cur_dir_esc: &str,
    is_operator: bool,
) -> String {
    let mut rows = String::new();
    for el in snap.elements.iter().take(64) {
        let handle = html_escape(&el.handle);
        let role = html_escape(&el.role);
        let name = html_escape(&el.accessible_name);
        let epoch = el.frame_epoch;
        let actions = if is_operator {
            format!(
                "<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/browser/act\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"profile\" value=\"default\">\
<input type=\"hidden\" name=\"target\" value=\"{handle}\">\
<input type=\"hidden\" name=\"frame_epoch\" value=\"{epoch}\">\
<input type=\"hidden\" name=\"action_json\" value=\"{{}}\">\
<button class=\"btn\" type=\"submit\">Click</button></form>\
<form class=\"file-form\" method=\"post\" action=\"/workspace/daemon/browser/add-to-chat\">\
<input type=\"hidden\" name=\"session_token\" value=\"{tok}\">\
<input type=\"hidden\" name=\"dir\" value=\"{cur_dir_esc}\">\
<input type=\"hidden\" name=\"profile\" value=\"default\">\
<input type=\"hidden\" name=\"handle\" value=\"{handle}\">\
<input type=\"hidden\" name=\"frame_epoch\" value=\"{epoch}\">\
<button class=\"btn\" type=\"submit\">Add to Chat</button></form>"
            )
        } else {
            "<span class=\"badge\">Read-only</span>".to_owned()
        };
        rows.push_str(&format!(
            "<tr><td><code>{handle}</code></td><td>{role}</td><td>{name}</td><td>{actions}</td></tr>\n"
        ));
    }
    let profile_esc = html_escape(&snap.profile);
    format!(
        "<section class=\"card card-spacer\" data-browser-snapshot=\"true\" aria-label=\"Browser @eN Snapshot\">\
<h4>Preview Browser @eN Snapshot <span class=\"badge\">{} refs</span> <span class=\"badge\">epoch {}</span></h4>\
<p class=\"badge\">profile: {profile_esc}</p>\
<div class=\"table-scroll\"><table><thead><tr><th>Ref</th><th>Role</th><th>Name</th><th>Action</th></tr></thead>\
<tbody>{rows}</tbody></table></div></section>",
        snap.elements.len(),
        snap.frame_epoch
    )
}

const MAX_WEB_EDITOR_RENDER_LINES: usize = 2_000;
const MAX_WEB_EDITOR_MINIMAP_ROWS: usize = 64;

/// View model for the pure-CSS Sublime-style `/editor` & `/ide` workbench page.
#[derive(Debug, Clone)]
pub struct EditorWorkbenchView<'a> {
    pub egress: EgressTier,
    pub rel_path: &'a str,
    pub content: &'a str,
    pub find_query: &'a str,
    pub find_case_sensitive: bool,
    pub goto_line: Option<usize>,
    pub authenticated_file: bool,
}

fn expand_tabs_escaped(raw: &str, tab_size: usize) -> String {
    let width = tab_size.max(1);
    let mut out = String::with_capacity(raw.len());
    let mut col = 0usize;
    for ch in raw.chars() {
        if ch == '\t' {
            let spaces = width - (col % width);
            for _ in 0..spaces {
                out.push(' ');
            }
            col = col.saturating_add(spaces);
        } else {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            out.push_str(&html_escape(s));
            col = col.saturating_add(1);
        }
    }
    out
}

fn render_editor_line_with_highlights(
    line_text: &str,
    line_byte_start: u64,
    matches: &[(usize, &srx_editor::BufferFindMatch)],
    active_match_idx: Option<usize>,
    tab_size: usize,
) -> String {
    let line_len = line_text.len() as u64;
    let line_byte_end = line_byte_start.saturating_add(line_len);
    let mut out = String::with_capacity(line_text.len() + 16);
    let mut cursor = 0usize;
    for &(match_idx, hit) in matches {
        if hit.range.end.0 <= line_byte_start || hit.range.start.0 >= line_byte_end {
            continue;
        }
        let rel_s = (hit.range.start.0.max(line_byte_start) - line_byte_start) as usize;
        let rel_e = (hit.range.end.0.min(line_byte_end) - line_byte_start) as usize;
        if rel_s < cursor || rel_e <= rel_s || rel_e > line_text.len() {
            continue;
        }
        if !line_text.is_char_boundary(rel_s) || !line_text.is_char_boundary(rel_e) {
            continue;
        }
        if rel_s > cursor {
            out.push_str(&expand_tabs_escaped(&line_text[cursor..rel_s], tab_size));
        }
        let cls = if active_match_idx == Some(match_idx + 1) {
            "srx-ed-match-active"
        } else {
            "srx-ed-match"
        };
        out.push_str("<mark class=\"");
        out.push_str(cls);
        out.push_str("\">");
        out.push_str(&expand_tabs_escaped(&line_text[rel_s..rel_e], tab_size));
        out.push_str("</mark>");
        cursor = rel_e;
    }
    if cursor < line_text.len() {
        out.push_str(&expand_tabs_escaped(&line_text[cursor..], tab_size));
    }
    if out.is_empty() { " ".to_owned() } else { out }
}

/// Renders the `/editor` & `/ide` Sublime-style workbench wrapping the `wasm32` editor island.
#[must_use]
pub fn render_editor_workbench_page(view: &EditorWorkbenchView<'_>) -> String {
    let raw_path = if view.rel_path.trim().is_empty() {
        "scratch.txt"
    } else {
        view.rel_path
    };
    let target = html_escape(raw_path);
    let basename = html_escape(raw_path.rsplit('/').next().unwrap_or(raw_path));
    let posture = match view.egress {
        EgressTier::AirgapLocal => "AIRGAP:LOCAL",
        EgressTier::LanVpnMesh => "LAN/VPN",
        EgressTier::InternetRelay => "RELAY",
    };

    let mut island = crate::wasm_client::WebEditorIsland::open_text(raw_path, view.content);
    island.find_case_sensitive = view.find_case_sensitive;
    if !view.find_query.is_empty() {
        let _ = island.set_find_query(view.find_query);
    }
    if let Some(ln) = view.goto_line {
        let _ = island.goto_line(ln);
    }
    let matches = island.find_matches();
    let indexed_matches: Vec<(usize, &srx_editor::BufferFindMatch)> =
        matches.iter().enumerate().collect();
    let status = island.status_bar();
    let tab_size = usize::from(island.indentation.normalized().tab_size);
    let active_line_1 = status.line;
    let find_val = html_escape(&island.find_query);
    let goto_val = view.goto_line.map(|n| n.to_string()).unwrap_or_default();
    let cs_checked = if view.find_case_sensitive {
        " checked"
    } else {
        ""
    };
    let hits_label = if island.find_query.is_empty() {
        "Find ready".to_owned()
    } else if status.find_matches == 0 {
        "0 matches".to_owned()
    } else {
        format!(
            "{}/{}",
            status.find_active_index.unwrap_or(1),
            status.find_matches
        )
    };
    let source_badge = if view.authenticated_file {
        "<span class=\"srx-ed-status-pill\">Workspace buffer</span>"
    } else {
        "<span class=\"srx-ed-status-pill\">Scratch island</span>"
    };
    let large_badge = if status.large_file_mode {
        "<span class=\"srx-ed-status-pill\">LargeFileMode (read-only)</span>"
    } else {
        ""
    };

    let all_lines: Vec<&str> = view.content.split('\n').collect();
    let render_count = all_lines.len().min(MAX_WEB_EDITOR_RENDER_LINES);
    let mut lines_html = String::new();
    let mut line_byte_start = 0u64;
    let mut hit_lines = std::collections::BTreeSet::new();
    for hit in &matches {
        hit_lines.insert(hit.line as usize + 1);
    }
    for (idx, raw_line) in all_lines.iter().take(render_count).enumerate() {
        let ln_1 = idx + 1;
        let line_cls = if ln_1 == active_line_1 {
            "srx-ed-line srx-ed-line-active"
        } else {
            "srx-ed-line"
        };
        let rendered = render_editor_line_with_highlights(
            raw_line,
            line_byte_start,
            &indexed_matches,
            status.find_active_index,
            tab_size,
        );
        lines_html.push_str("<li class=\"");
        lines_html.push_str(line_cls);
        lines_html.push_str("\" data-line=\"");
        lines_html.push_str(&ln_1.to_string());
        lines_html.push_str("\"><span class=\"srx-ed-gutter\">");
        lines_html.push_str(&ln_1.to_string());
        lines_html.push_str("</span><span class=\"srx-ed-code\">");
        lines_html.push_str(&rendered);
        lines_html.push_str("</span></li>");
        line_byte_start = line_byte_start.saturating_add(raw_line.len() as u64 + 1);
    }

    let mm_total = all_lines.len().max(1);
    let mm_rows = mm_total.min(MAX_WEB_EDITOR_MINIMAP_ROWS);
    let mut minimap_html = String::new();
    for r in 0..mm_rows {
        let start_ln = (r * mm_total) / mm_rows + 1;
        let end_ln = (((r + 1) * mm_total) / mm_rows).max(start_ln);
        let has_hit = (start_ln..=end_ln).any(|ln| hit_lines.contains(&ln));
        let is_active = active_line_1 >= start_ln && active_line_1 <= end_ln;
        let mut cls = String::from("srx-ed-mm-row");
        if has_hit {
            cls.push_str(" srx-ed-mm-hit");
        }
        if is_active {
            cls.push_str(" srx-ed-mm-active");
        }
        minimap_html.push_str("<span class=\"");
        minimap_html.push_str(&cls);
        minimap_html.push_str("\"></span>");
    }

    let truncation_note = if all_lines.len() > MAX_WEB_EDITOR_RENDER_LINES {
        format!(
            "<p class=\"srx-ed-hints\">Showing first {MAX_WEB_EDITOR_RENDER_LINES} of {} lines.</p>",
            all_lines.len()
        )
    } else {
        String::new()
    };

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\" />\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\
<title>Sharbh Web Editor</title><link rel=\"stylesheet\" href=\"/assets/app.css\" /></head>\
<body><main id=\"srx-editor-root\" class=\"srx-ed-shell\" data-island=\"srx-editor-wasm\" data-path=\"{target}\" data-egress=\"{posture}\">\
<header class=\"srx-ed-header\">\
<div class=\"srx-ed-title-row\"><h1>Sharbh Editor</h1><span class=\"srx-ed-tab\">{basename}</span><span class=\"srx-ed-crumbs\"><code>{target}</code></span><span class=\"badge\">{posture}</span></div>\
<nav aria-label=\"Workspace navigation\"><a href=\"/\">Home</a> <a href=\"/delta\">Delta</a> <a href=\"/marketplace\">Marketplace</a> <a href=\"/?mode=tv\">TV Wallboard</a></nav>\
</header>\
<section class=\"srx-ed-toolbar\" aria-label=\"Find and Goto\">\
<form class=\"srx-ed-form\" method=\"GET\" action=\"/editor\">\
<input type=\"hidden\" name=\"path\" value=\"{target}\" />\
<input type=\"text\" name=\"find\" value=\"{find_val}\" placeholder=\"Find in buffer...\" aria-label=\"Find query\" />\
<label class=\"srx-ed-case\"><input type=\"checkbox\" name=\"cs\" value=\"1\"{cs_checked} /> Aa</label>\
<input type=\"number\" name=\"goto\" min=\"1\" value=\"{goto_val}\" placeholder=\"Line\" aria-label=\"Goto line\" />\
<button type=\"submit\">Go</button>\
<span class=\"srx-ed-hits\">{hits_label}</span>\
</form>\
<p class=\"srx-ed-hints\">Ctrl+F Find · Alt+Enter Find All · Ctrl+D Next Match · Ctrl+P Goto Anything · Ctrl+G Goto Line</p>\
</section>\
<section class=\"srx-ed-body\" aria-label=\"Editor canvas\">\
<div class=\"srx-ed-canvas\"><ol class=\"srx-ed-lines\">{lines_html}</ol>{truncation_note}</div>\
<aside class=\"srx-ed-minimap\" aria-label=\"Minimap\">{minimap_html}</aside>\
</section>\
<footer class=\"srx-ed-status\" data-widget-id=\"editor-status-bar\">\
<div class=\"srx-ed-status-group\"><span class=\"srx-ed-status-pill\">Ln {}, Col {}</span><span class=\"srx-ed-status-pill\">{}</span><span class=\"srx-ed-status-pill\">{}</span><span class=\"srx-ed-status-pill\">{} lines</span><span class=\"srx-ed-status-pill\">Sublime</span>{source_badge}{large_badge}</div>\
<span>Zero browser persistent storage (INV-SURF-06, FF-185). Document CSP active.</span>\
</footer>\
</main></body></html>",
        status.line, status.col, status.indent_label, status.eol_label, status.line_count
    )
}

/// Renders the `/editor` shell that mounts the `wasm32` editor island with zero browser storage.
pub fn render_editor_island_page(egress: EgressTier, rel_path: Option<&str>) -> String {
    render_editor_workbench_page(&EditorWorkbenchView {
        egress,
        rel_path: rel_path.unwrap_or("scratch.txt"),
        content: "",
        find_query: "",
        find_case_sensitive: false,
        goto_line: None,
        authenticated_file: false,
    })
}

#[cfg(test)]
mod issue_1291_ui_tests {
    use super::*;

    fn workspace_html() -> String {
        let sess = WebSessionSummary {
            session_token: "tok-1".to_owned(),
            sas_code: "123456".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999_999,
            gpu_backend: "CPU".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "f2".to_owned(),
        };
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        render_workspace_page(&WorkspaceView {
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
            browser_snapshot: None,
        })
    }

    /// Returns the `id` of each visually hidden radio or checkbox input in `html`.
    fn sr_only_control_ids(html: &str) -> Vec<String> {
        let mut ids = Vec::new();
        for chunk in html.split("<input class=\"sr-only\" type=\"").skip(1) {
            let Some((_, after_id)) = chunk.split_once(" id=\"") else {
                continue;
            };
            let Some((id, _)) = after_id.split_once('"') else {
                continue;
            };
            ids.push(id.to_owned());
        }
        ids
    }

    #[test]
    fn every_sr_only_control_label_has_a_focus_visible_ring() {
        let css = build_app_css();
        let daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        let mut ids = sr_only_control_ids(&workspace_html());
        ids.extend(sr_only_control_ids(&render_pairing_page(
            EgressTier::AirgapLocal,
            true,
            "0011",
            None,
            0,
        )));
        ids.extend(sr_only_control_ids(&render_thread_hub_html(
            &daemon,
            EgressTier::AirgapLocal,
            "tok-1",
            "",
            true,
        )));
        for expected in ["view-threads", "fam-sharbh", "morph-f2", "t3-pf-claude"] {
            assert!(
                ids.iter().any(|id| id == expected),
                "no sr-only control {expected}"
            );
        }
        let missing: Vec<&String> = ids
            .iter()
            .filter(|id| !css.contains(&format!(":root:has(#{id}:focus-visible) ")))
            .collect();
        assert!(missing.is_empty(), "no focus ring rule for {missing:?}");
    }

    #[test]
    fn community_theme_family_slugs_resolve_and_emit_css_for_all_modes() {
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
            let (validated_ref, _) = crate::security::validate_theme_slug(slug)
                .unwrap_or_else(|e| panic!("validate_theme_slug failed for {slug}: {e}"));
            assert!(matches!(
                validated_ref,
                srx_icons::community::ThemeRef::Community(_)
            ));
            let is_dual = !matches!(slug, "nord" | "dracula");
            for (pol, cvd) in [
                ("dark", "std"),
                ("dark", "cvd"),
                ("light", "std"),
                ("light", "cvd"),
            ] {
                let path = format!("/assets/theme/{slug}/{pol}/{cvd}.css");
                let parsed = parse_theme_css_route(&path);
                if pol == "light" && !is_dual {
                    assert!(
                        parsed.is_none(),
                        "dark-only {slug} should reject light route"
                    );
                } else {
                    let (tref, want_cvd) = parsed.unwrap_or_else(|| panic!("missing route {path}"));
                    assert_eq!(want_cvd, cvd == "cvd");
                    let css = build_theme_css(tref, want_cvd);
                    assert!(!css.is_empty(), "empty CSS for {path}");
                    assert!(css.contains("--bg:"));
                }
            }
        }
    }

    #[test]
    fn protocol_events_card_escapes_html_and_marks_untrusted() {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        state.apply_a2a_task(srx_proto::A2aTaskSummary {
            id: "a2a-<x>".to_owned(),
            context_id: "ctx".to_owned(),
            status: srx_proto::A2aTaskStatus::Submitted,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            summary: "<script>alert(1)</script>".to_owned(),
        });
        state.apply_lsp_diag(srx_proto::LspDiagSummary {
            uri: "file:///a.rs".to_owned(),
            line: 10,
            character: 2,
            severity: 1,
            code: None,
            message: "bad <b>tag</b>".to_owned(),
        });
        let html = render_protocol_events_card_html(&state);
        assert!(html.contains("UntrustedExternal"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;b&gt;tag&lt;/b&gt;"));

        let sess = WebSessionSummary {
            session_token: "tok-proto".to_owned(),
            sas_code: "123456".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999_999,
            gpu_backend: "CPU".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "f2".to_owned(),
        };
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let daemon = DaemonSnapshot {
            connected: true,
            ..DaemonSnapshot::default()
        };
        let page_html = render_workspace_page_with_protocols(
            &WorkspaceView {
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
                browser_snapshot: None,
            },
            &state,
        );
        assert!(page_html.contains("<section class=\"card\" id=\"protocol-events\">"));
        assert!(page_html.contains("UntrustedExternal"));
        assert!(!page_html.contains("<script>alert(1)</script>"));
        assert!(page_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn tv_protocol_badge_is_empty_by_default_and_readonly_when_populated() {
        let empty = srx_proto::ProtocolSurfaceState::default();
        assert!(render_tv_protocol_badge_html(&empty).is_empty());

        let mut state = srx_proto::ProtocolSurfaceState::default();
        state.apply_a2a_task(srx_proto::A2aTaskSummary {
            id: "t1".to_owned(),
            context_id: "c1".to_owned(),
            status: srx_proto::A2aTaskStatus::Working,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            summary: "<script>bad</script>".to_owned(),
        });
        state.apply_lsp_diag(srx_proto::LspDiagSummary {
            uri: "file:///a.rs".to_owned(),
            line: 0,
            character: 0,
            severity: 1,
            code: Some("BIDI".to_owned()),
            message: "bidi".to_owned(),
        });
        let badge = render_tv_protocol_badge_html(&state);
        assert!(badge.contains("id=\"tv-protocol-badge\""));
        assert!(badge.contains("A2A 1"));
        assert!(badge.contains("LSP 1"));
        assert!(!badge.contains("<form"));
        assert!(!badge.contains("<button"));
        assert!(!badge.contains("<input"));
        assert!(!badge.contains("<script"));

        let board = WorkspacePlanBoard::default();
        let daemon = DaemonSnapshot {
            connected: true,
            protocol_surface: state,
            ..DaemonSnapshot::default()
        };
        let tv_html = render_tv_wallboard(&TvWallboardView {
            egress: EgressTier::AirgapLocal,
            workspace_label: "sharbh",
            active_sessions: 0,
            plan_board: &board,
            daemon: &daemon,
            disconnected_secs: 0,
            refresh_secs: None,
            focus_tile: 1,
            oled_minute_tick: 0,
        });
        assert!(tv_html.contains("id=\"tv-protocol-badge\""));
    }

    #[test]
    fn proximity_and_optical_cards_render_prangri_status_widgets() {
        let airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let proximity = ProximitySurfaceView::active(120, None);
        let prox_html =
            render_proximity_disclosure_card_html(EgressTier::LanVpnMesh, &airgap, &proximity);
        assert!(prox_html.contains("data-widget-id=\"proximity-status\""));
        assert!(prox_html.contains("srx-widget-status-toast"));
        assert!(!prox_html.contains("<script"));
        assert!(!prox_html.contains("style="));

        let frontier = OpticalFrontierSurfaceView {
            workspace_id: "ws-1".to_owned(),
            repo_head_short: "abcdef1".to_owned(),
            frame_count: 3,
            signature_verified: true,
            airgap_enforced: true,
        };
        let opt_html = render_optical_frontier_card_html(&frontier);
        assert!(opt_html.contains("data-widget-id=\"optical-frontier-status\""));
        assert!(opt_html.contains("srx-widget-status-toast"));
        assert!(!opt_html.contains("<script"));
        assert!(!opt_html.contains("style="));
    }

    #[test]
    fn worktree_diff_and_ptc_trace_render_crumb_and_accordion_widgets() {
        let wd = WorktreeDiffResp {
            worktree_id: "wt-42".to_owned(),
            diff_utf8: "diff --git a/crates/srx-web/src/ui.rs b/crates/srx-web/src/ui.rs\n--- a/crates/srx-web/src/ui.rs\n+++ b/crates/srx-web/src/ui.rs\n@@ -1 +1 @@\n-old\n+new\n".to_owned(),
            truncated: false,
        };
        let diff_html = render_worktree_diff_html(&wd);
        assert!(diff_html.contains("data-widget-id=\"worktree-diff-crumbs\""));
        assert!(diff_html.contains("srx-widget-crumbs"));
        assert!(diff_html.contains("wt-42"));
        assert!(diff_html.contains("ui.rs"));
        assert!(!diff_html.contains("<script"));
        assert!(!diff_html.contains("style="));

        let view = srx_kit::PtcTraceViewModel {
            exec_id: 7,
            script_sha256: srx_proto::ContentDigest([0x11; 32]),
            surface: srx_proto::SurfaceKind::Web,
            read_only_share: false,
            status: srx_kit::PtcTraceStatus::Completed,
            status_pill: srx_kit::PtcStatusPill {
                status: srx_kit::PtcTraceStatus::Completed,
                completed_steps: 1,
                total_host_calls: 1,
                wall_ms: 12,
                taint_rank_out: srx_proto::TrustRank::ToolOutput,
                badge_text: "OK".to_owned(),
                read_only_surface: false,
            },
            steps: vec![srx_kit::PtcStepRow {
                index: 0,
                tool_name: "read<tool>".to_owned(),
                ok: true,
                byte_len: 64,
                trust_rank: srx_proto::TrustRank::ToolOutput,
                spilled_slot_id: None,
                expanded: true,
                span_preview: Some("hello <b>world</b>".to_owned()),
                span_truncated: false,
            }],
            taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
            taint_rank_out: srx_proto::TrustRank::ToolOutput,
            vm_ops_used: 10,
            host_calls_used: 1,
            peak_heap_bytes: 512,
            wall_ms: 12,
            redacted_hits: 0,
            rule_id: None,
            rolled_back_paths: Vec::new(),
            output_preview: None,
            diagnostic_summary: None,
            approval_banner: None,
            rollback_action: None,
        };
        let trace_html = render_ptc_trace_card_html_with_controls(&view, None, "src", false, None);
        assert!(trace_html.contains("data-widget-id=\"ptc-trace-steps\""));
        assert!(trace_html.contains("srx-widget-accordion"));
        assert!(trace_html.contains("read&lt;tool&gt;"));
        assert!(trace_html.contains("hello &lt;b&gt;world&lt;/b&gt;"));
        assert!(!trace_html.contains("<script"));
        assert!(!trace_html.contains("style="));
    }

    #[test]
    fn web_views_wire_all_remaining_eight_prangri_widgets_zero_js() {
        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon,
            "tok",
            "",
            true,
            "claude<script>",
            "closed",
            "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-status-bar\""));
        assert!(ade.contains("data-widget-id=\"ade-toggle-sandbox\""));
        assert!(ade.contains("data-widget-id=\"ade-select-preset\""));
        assert!(ade.contains("claude&lt;script&gt;"));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));

        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-theme-picker\""));
        assert!(hub.contains("data-widget-id=\"opencode-quick-actions\""));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));

        let entries = [WorkspaceEntry {
            name: "lib.rs".to_owned(),
            rel_path: "src/lib.rs".to_owned(),
            is_dir: false,
            size_bytes: 128,
        }];
        let session = WebSessionSummary {
            session_token: "tok".to_owned(),
            sas_code: "000-000".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: 9_999_999,
            gpu_backend: "Software".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Compact,
            morph_profile: "plain".to_owned(),
        };
        let board = WorkspacePlanBoard::default();
        let probe = PolicyProbeInput::default();
        let ws = WorkspaceView {
            egress: EgressTier::AirgapLocal,
            session: &session,
            active_sessions: 1,
            workspace_label: "sharbh",
            current_dir: "src",
            entries: &entries,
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
            browser_snapshot: None,
        };
        let ws_html = render_workspace_page_for_view(&ws, "files");
        assert!(ws_html.contains("data-widget-id=\"workspace-file-tree\""));
        assert!(ws_html.contains("srx-widget-tree"));
        assert!(!ws_html.contains("<script"));
        assert!(!ws_html.contains("style="));

        let mkt = render_marketplace_page_for_tap(
            EgressTier::AirgapLocal,
            None,
            "hub",
            "lint<x>",
            "",
            None,
            None,
        );
        assert!(mkt.contains("data-widget-id=\"marketplace-query-state\""));
        assert!(mkt.contains("lint&lt;x&gt;"));
        assert!(!mkt.contains("<script"));
        assert!(!mkt.contains("style="));

        let err = render_error_page(EgressTier::AirgapLocal, "SRX-WEB-E03", "Denied <b>now</b>");
        assert!(err.contains("data-widget-id=\"error-dialog-sheet\""));
        assert!(err.contains("Denied &lt;b&gt;now&lt;/b&gt;"));
        assert!(!err.contains("<script"));
        assert!(!err.contains("style="));

        // An expired-session chat page keeps the typed draft, escaped, with a login link.
        let draft = render_chat_draft_page(
            EgressTier::AirgapLocal,
            "Session expired",
            "Sign in again.",
            "keep <b>me</b> & this",
        );
        assert!(draft.contains("Session expired"));
        assert!(draft.contains("keep &lt;b&gt;me&lt;/b&gt; &amp; this"));
        assert!(!draft.contains("keep <b>me</b>"));
        assert!(draft.contains("Go to the start page"));
        assert!(draft.contains("<textarea"));
        assert!(!draft.contains("<script"));
    }

    #[test]
    fn adr0034_ui_iframe_guard_rejects_hangul_filler_and_interlinear() {
        for ch in ['\u{3164}', '\u{FFF9}', '\u{FFFB}', '\u{E0001}'] {
            assert!(
                is_unsafe_iframe_char(ch),
                "iframe guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_unsafe_iframe_char('a'));
    }

    #[test]
    fn web_views_wire_m3b_batch3_presenters_zero_js() {
        let mut proto = srx_proto::ProtocolSurfaceState::default();
        proto.apply_lsp_diag(srx_proto::LspDiagSummary {
            uri: "file:///a.rs".to_owned(),
            line: 3,
            character: 1,
            severity: 1,
            code: None,
            message: "err <script>x</script>".to_owned(),
        });
        let proto_html = render_protocol_events_card_html(&proto);
        assert!(proto_html.contains("data-widget-id=\"protocol-event-log\""));
        assert!(proto_html.contains("[ERR]"));
        assert!(proto_html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!proto_html.contains("<script"));
        assert!(!proto_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-section-chips\""));
        assert!(hub.contains("data-widget-id=\"opencode-session-stepper\""));
        assert!(hub.contains("data-widget-id=\"opencode-shortcut-sheet\""));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));

        let ade_op = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        let ade_obs = render_antigravity_workbench_html(
            &daemon, "tok", "", false, "claude", "closed", "strict",
        );
        assert!(ade_op.contains("data-widget-id=\"ade-quick-menu\""));
        assert!(!ade_obs.contains("data-widget-id=\"ade-quick-menu\""));
        assert!(!ade_op.contains("<script"));
        assert!(!ade_op.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch4_presenters_zero_js() {
        let mut eval = srx_kit::EvalGateView::new("g-1", "deadbeef", 10);
        eval.record_case("c1", "Output", true, "ok");
        let eval_html = render_eval_gate_card_html(EgressTier::AirgapLocal, &eval);
        assert!(eval_html.contains("data-widget-id=\"eval-gate-alert\""));
        assert!(eval_html.contains("data-widget-id=\"eval-gate-inspector\""));
        assert!(!eval_html.contains("<script"));
        assert!(!eval_html.contains("style="));

        let cat = MarketCatalogPage {
            tap: "hub".to_owned(),
            snapshot_version: 1,
            revocation_epoch: 1,
            total_matched: 0,
            rows: Vec::new(),
            shards: Vec::new(),
            source: "cache".to_owned(),
        };
        let mkt_html = render_marketplace_page_for_tap(
            EgressTier::AirgapLocal,
            Some(&cat),
            "hub",
            "",
            "",
            None,
            None,
        );
        assert!(mkt_html.contains("data-widget-id=\"marketplace-pagination\""));
        assert!(!mkt_html.contains("<script"));
        assert!(!mkt_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-work-mode-radio\""));
        assert!(ade.contains("data-widget-id=\"ade-subagent-cap-slider\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch5_presenters_zero_js() {
        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-notes-textarea\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));

        let hub_op = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub_op.contains("data-widget-id=\"opencode-env-segmented\""));
        assert!(hub_op.contains("data-widget-id=\"opencode-kpi-sessions\""));
        assert!(hub_op.contains("data-widget-id=\"opencode-model-combobox\""));
        assert!(hub_op.contains("data-widget-id=\"opencode-hub-tooltip\""));
        assert!(!hub_op.contains("<script"));
        assert!(!hub_op.contains("style="));

        let hub_ro = render_opencode_hub_live(&daemon, None, "", "tok", "", false);
        assert!(hub_ro.contains("[sealed]"));
        assert!(!hub_ro.contains("data-widget-id=\"opencode-hub-tooltip\""));
    }

    #[test]
    fn web_views_wire_m3b_batch6_presenters_zero_js() {
        let cat = MarketCatalogPage {
            tap: "hub".to_owned(),
            snapshot_version: 1,
            revocation_epoch: 1,
            total_matched: 0,
            rows: Vec::new(),
            shards: Vec::new(),
            source: "cache".to_owned(),
        };
        let mkt_html = render_marketplace_page_for_tap(
            EgressTier::AirgapLocal,
            Some(&cat),
            "hub",
            "rust",
            "",
            None,
            None,
        );
        assert!(mkt_html.contains("data-widget-id=\"marketplace-search-filter\""));
        assert!(mkt_html.contains("data-widget-id=\"marketplace-empty-state\""));
        assert!(mkt_html.contains("No catalog entries matched this filter."));
        assert!(!mkt_html.contains("<script"));
        assert!(!mkt_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-layout-divider\""));
        assert!(hub.contains("data-widget-id=\"opencode-workflow-stepper\""));
        assert!(hub.contains("data-widget-id=\"opencode-tab-panels\""));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch7_presenters_zero_js() {
        let daemon = DaemonSnapshot::default();
        let ade_op = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade_op.contains("data-widget-id=\"ade-schedule-calendar\""));
        assert!(ade_op.contains("data-widget-id=\"ade-aux-drawer\""));
        assert!(ade_op.contains("data-widget-id=\"ade-work-kanban\""));
        assert!(!ade_op.contains("<script"));
        assert!(!ade_op.contains("style="));

        let ade_ro = render_antigravity_workbench_html(
            &daemon, "tok", "", false, "claude", "closed", "strict",
        );
        assert!(!ade_ro.contains("data-widget-id=\"ade-aux-drawer\""));

        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-theme-swatches\""));
        assert!(hub.contains("data-widget-id=\"opencode-terminal-pane\""));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch8_presenters_zero_js() {
        let mut eval = srx_kit::EvalGateView::new("g-1", "deadbeef", 10);
        eval.record_case("c1", "Output", true, "ok");
        let eval_html = render_eval_gate_card_html(EgressTier::AirgapLocal, &eval);
        assert!(eval_html.contains("data-widget-id=\"eval-gate-rating\""));
        assert!(eval_html.contains("data-widget-id=\"eval-gate-chart\""));
        assert!(!eval_html.contains("<script"));
        assert!(!eval_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-schedule-time\""));
        assert!(ade.contains("data-widget-id=\"ade-notification-center\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));

        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-palette-hotkey\""));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch9_presenters_zero_js() {
        let mut status = srx_kit::IdentityStatusView::inactive();
        status.active = true;
        status.srx_id_short = Some("SRX-1234".to_owned());
        status.device_count = 1;
        let detail = IdentityDetailView {
            status,
            ..IdentityDetailView::inactive()
        };
        let id_html = render_identity_detail_card_html(EgressTier::AirgapLocal, false, &detail);
        assert!(id_html.contains("data-widget-id=\"identity-avatar-badge\""));
        assert!(!id_html.contains("<script"));
        assert!(!id_html.contains("style="));
        assert!(!id_html.contains("<form"));
        assert!(!id_html.contains("<button"));

        let pair_html = render_pairing_page(EgressTier::AirgapLocal, true, "deadbeef", None, 0);
        assert!(pair_html.contains("data-widget-id=\"pairing-pin-input\""));
        assert!(!pair_html.contains("<script"));
        assert!(!pair_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-subagents-skeleton\""));
        assert!(ade.contains("data-widget-id=\"ade-file-drop-zone\""));
        assert!(ade.contains("data-widget-id=\"ade-workbench-markdown\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch10_presenters_zero_js() {
        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-policy-collapsible\""));
        assert!(ade.contains("data-widget-id=\"ade-subagent-meter\""));
        assert!(ade.contains("data-widget-id=\"ade-browser-tags\""));
        assert!(ade.contains("data-widget-id=\"ade-activity-timeline\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));

        let hub = render_opencode_hub_live(&daemon, None, "", "tok", "", true);
        assert!(hub.contains("data-widget-id=\"opencode-command-bar\""));
        assert!(!hub.to_ascii_lowercase().contains("ctrl+p"));
        assert!(!hub.contains("<script"));
        assert!(!hub.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch11_presenters_zero_js() {
        let mut status = srx_kit::IdentityStatusView::inactive();
        status.active = true;
        status.srx_id_short = Some("SRX-SECRET-WEB".to_owned());
        status.device_count = 1;
        let detail = IdentityDetailView {
            status,
            ..IdentityDetailView::inactive()
        };
        let id_html = render_identity_detail_card_html(EgressTier::AirgapLocal, false, &detail);
        assert!(id_html.contains("data-widget-id=\"identity-code-chip\""));
        assert!(id_html.contains("[MASKED]"));
        assert!(id_html.contains("********"));
        assert!(!id_html.contains("<script"));
        assert!(!id_html.contains("style="));

        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-budget-range\""));
        assert!(ade.contains("data-widget-id=\"ade-docs-link\""));
        assert!(ade.contains("data-widget-id=\"ade-runtime-json-tree\""));
        assert!(ade.contains("data-widget-id=\"ade-capability-transfer\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));
    }

    #[test]
    fn web_views_wire_m3b_batch12_presenters_zero_js() {
        let daemon = DaemonSnapshot::default();
        let ade = render_antigravity_workbench_html(
            &daemon, "tok", "", true, "claude", "closed", "strict",
        );
        assert!(ade.contains("data-widget-id=\"ade-radial-gauges\""));
        assert!(ade.contains("data-widget-id=\"ade-feature-bento\""));
        assert!(ade.contains("data-widget-id=\"ade-comparison-matrix\""));
        assert!(ade.contains("data-widget-id=\"ade-island-cta\""));
        assert!(ade.contains("data-widget-id=\"ade-pipeline-flow\""));
        assert!(ade.contains("rel=\"noopener noreferrer\""));
        assert!(!ade.contains("<script"));
        assert!(!ade.contains("style="));
    }
}

#[cfg(test)]
mod chat_text_wrap_tests {
    use super::*;

    fn node(role: &str, content: &str) -> srx_proto::ChatNodeRecord {
        srx_proto::ChatNodeRecord {
            node_id: format!("n-{role}"),
            session_id: "s-1".to_owned(),
            turn_index: 0,
            role: role.to_owned(),
            content: content.to_owned(),
            model_id: None,
            reasoning: None,
            trust_rank: 0,
            tainted: false,
            payload_cas_hex: String::new(),
            created_ns: 1,
        }
    }

    fn detail(nodes: Vec<srx_proto::ChatNodeRecord>) -> srx_proto::ChatSessionDetailResp {
        srx_proto::ChatSessionDetailResp {
            session: srx_proto::ChatSessionRecord {
                session_id: "s-1".to_owned(),
                parent_session_id: None,
                repo_id: "default".to_owned(),
                title: "T".to_owned(),
                agent_mode: "build".to_owned(),
                autonomy_mode: "manual".to_owned(),
                sandbox_tier: "standard".to_owned(),
                egress_tier: "AirgapLocal".to_owned(),
                tainted: false,
                archived: false,
                created_ns: 1,
                updated_ns: 1,
                worktree_id: None,
                terminal_session_id: None,
                browser_profile_id: None,
            },
            nodes,
            inbox: Vec::new(),
        }
    }

    #[test]
    fn chat_text_css_rule_wraps_and_keeps_line_breaks() {
        let css = build_app_css();
        // The chat text class exists and wraps long and multi-line content.
        assert!(
            css.contains(
                ".chat-text { color: var(--ink); white-space: pre-wrap; overflow-wrap: anywhere; }"
            ),
            "app.css must define a wrapping .chat-text rule"
        );
        // The shared one-line title class stays clipped for titles and labels.
        assert!(css.contains(".plan-title { color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }"));
    }

    #[test]
    fn prompt_form_starts_with_the_mode_of_the_open_chat() {
        let prompt_form =
            |daemon: &DaemonSnapshot, chat: Option<&srx_proto::ChatSessionDetailResp>| {
                let hub = render_opencode_hub_live(daemon, chat, "", "tok", "", true);
                let form = hub
                    .split("action=\"/workspace/daemon/chat/prompt\"")
                    .nth(1)
                    .and_then(|rest| rest.split("</form>").next());
                form.unwrap_or_else(|| panic!("no prompt form")).to_owned()
            };
        let mut d = detail(vec![node("user", "hi")]);
        d.session.agent_mode = "Plan".to_owned();
        let form = prompt_form(&DaemonSnapshot::default(), Some(&d));
        assert!(form.contains("<option value=\"Plan\" selected>"), "{form}");
        assert_eq!(form.matches(" selected").count(), 1, "{form}");

        // Without an open chat, the form is for the newest chat.
        let daemon = DaemonSnapshot {
            chat_sessions: vec![d.session.clone()],
            ..DaemonSnapshot::default()
        };
        assert!(prompt_form(&daemon, None).contains("<option value=\"Plan\" selected>"));
        assert!(
            prompt_form(&DaemonSnapshot::default(), None)
                .contains("<option value=\"Build\" selected>")
        );
    }

    #[test]
    fn timeline_renders_chat_text_class_and_keeps_newlines() {
        let long_token = "#".repeat(120);
        let content = format!("Line A\nLine B\n\n    indented code\n{long_token}");
        let d = detail(vec![node("user", &content)]);
        let hub =
            render_opencode_hub_live(&DaemonSnapshot::default(), Some(&d), "", "tok", "", true);
        // The message content uses the wrapping class, not the one-line title class.
        assert!(
            hub.contains("<span class=\"chat-text\">Line A\nLine B"),
            "chat message must render inside a .chat-text span with its line breaks"
        );
        // The full content, including the end, stays in the HTML.
        assert!(
            hub.contains(&long_token),
            "the end of a long message must stay"
        );
        assert!(hub.contains("    indented code"), "indentation must stay");
    }

    #[test]
    fn host_discovery_card_is_zero_js_escapes_html_and_gates_rescan_form() {
        let mut daemon = DaemonSnapshot {
            host_discovery: Some(srx_proto::HostDiscoveryStatusResp {
                discovery_epoch: 4,
                probe_stage: srx_proto::ProbeStage::FullReady,
                debounced: false,
                retry_after_ms: 0,
                defaults: srx_proto::HostDetectedDefaultsDto {
                    path_entries: vec!["/usr/bin".to_owned()],
                    git_user_name: Some("<script>alert(1)</script>".to_owned()),
                    git_user_email: None,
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
                accounts: Vec::new(),
                diagnostics: srx_proto::HostDiscoveryDiagnostics {
                    discovery_epoch: 4,
                    ..srx_proto::HostDiscoveryDiagnostics::default()
                },
            }),
            ..DaemonSnapshot::default()
        };

        let op_html = render_host_discovery_card(&daemon, "tok123", "", true);
        assert!(op_html.contains("Shadow Defaults (HostDetected)"));
        assert!(op_html.contains("Detected Accounts (Live Inventory)"));
        assert!(op_html.contains("creds stripped"));
        assert!(op_html.contains("data-host-discovery-recovery=\"true\""));
        assert!(op_html.contains("/workspace/daemon/host-discovery/rescan"));
        assert!(op_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!op_html.to_ascii_lowercase().contains("<script"));
        assert!(!op_html.to_ascii_lowercase().contains("style="));

        let viewer_html = render_host_discovery_card(&daemon, "tok123", "", false);
        assert!(!viewer_html.contains("/workspace/daemon/host-discovery/rescan"));

        let kiosk_snap = daemon.for_kiosk();
        assert!(kiosk_snap.host_discovery.is_none());
        assert_eq!(
            render_host_discovery_card(&kiosk_snap, "tok123", "", false),
            ""
        );

        if let Some(ref mut hd) = daemon.host_discovery {
            hd.accounts.push(srx_proto::ShadowAccountDto {
                account_fp: "fp-claude".to_owned(),
                provider: "anthropic".to_owned(),
                handle_label: "work".to_owned(),
                default_billing_class: "api".to_owned(),
                trust_ring_hint: "personal".to_owned(),
                observed: srx_proto::ObservedState::ActiveLocal,
                verdict: srx_proto::PolicyVerdict::Allowed,
                source_kind: "env".to_owned(),
                usage_source: "none".to_owned(),
            });
        }
        let active_html = render_host_discovery_card(&daemon, "tok123", "", true);
        assert!(active_html.contains("anthropic (fp-claude)"));
        assert!(!active_html.contains("data-host-discovery-recovery=\"true\""));

        daemon.host_usage_rollup = Some(srx_proto::HostUsageRollupResp::disabled());
        let dis_html = render_host_discovery_card(&daemon, "tok123", "", true);
        assert!(dis_html.contains("data-host-usage-rollup=\"true\""));
        assert!(dis_html.contains("allow_session_usage_scan = true"));
        assert!(!dis_html.contains("/workspace/daemon/host-discovery/usage/rescan"));

        daemon.host_usage_rollup = Some(srx_proto::HostUsageRollupResp {
            enabled: true,
            rollup_epoch: 2,
            scan_ms: 3,
            files_tracked: 1,
            bytes_read_total: 256,
            symlink_skips: 0,
            truncated_files: 0,
            providers: vec![srx_proto::OfflineProviderRollupDto {
                provider: "<img src=x onerror=alert(1)>".to_owned(),
                source_kind: "claude_jsonl".to_owned(),
                accuracy: srx_proto::UsageAccuracy::Estimated,
                files_scanned: 1,
                lines_parsed: 2,
                lines_skipped: 0,
                input_tokens: 100,
                output_tokens: 20,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
                request_count: 1,
                today_input_tokens: 100,
                today_output_tokens: 20,
                last_7d_input_tokens: 100,
                last_7d_output_tokens: 20,
                last_30d_input_tokens: 100,
                last_30d_output_tokens: 20,
                last_event_epoch_ms: None,
            }],
            models: vec![srx_proto::OfflineModelUsageDto {
                provider: "moonshot".to_owned(),
                model: "kimi-k2<script>bad()</script>".to_owned(),
                input_tokens: 100,
                output_tokens: 20,
                cache_read_tokens: 10,
                cache_write_tokens: 5,
                reasoning_tokens: 4,
                request_count: 1,
                last_event_epoch_ms: None,
            }],
        });
        let ur_op = render_host_discovery_card(&daemon, "tok123", "", true);
        assert!(ur_op.contains("Offline Usage Rollups (Estimated)"));
        assert!(ur_op.contains("data-host-usage-models=\"true\""));
        assert!(ur_op.contains("kimi-k2&lt;script&gt;bad()&lt;/script&gt;"));
        assert!(ur_op.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(ur_op.contains("/workspace/daemon/host-discovery/usage/rescan"));
        assert!(!ur_op.to_ascii_lowercase().contains("<script"));
        assert!(!ur_op.to_ascii_lowercase().contains("style="));
        let ur_viewer = render_host_discovery_card(&daemon, "tok123", "", false);
        assert!(ur_viewer.contains("data-host-usage-models=\"true\""));
        assert!(!ur_viewer.contains("/workspace/daemon/host-discovery/usage/rescan"));
        assert!(daemon.for_kiosk().host_usage_rollup.is_none());
    }

    #[test]
    fn workbench_renders_markdown_thinking_roles_and_build_plan_toggle() {
        let session = WebSessionSummary {
            session_token: "op-tok-123".to_owned(),
            sas_code: "123456".to_owned(),
            role: "Operator".to_owned(),
            expires_ns: i64::MAX,
            gpu_backend: "CPU".to_owned(),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: UiDensity::Normal,
            morph_profile: "f2".to_owned(),
        };
        let chat_sessions = vec![srx_proto::ChatSessionRecord {
            session_id: "sid-plan-1".to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: "Plan Session".to_owned(),
            agent_mode: "Plan".to_owned(),
            autonomy_mode: "balanced".to_owned(),
            sandbox_tier: "strict".to_owned(),
            egress_tier: "airgap_local".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }];
        let nodes = vec![
            srx_proto::ChatNodeRecord {
                node_id: "n-1".to_owned(),
                session_id: "sid-plan-1".to_owned(),
                turn_index: 1,
                role: "user".to_owned(),
                content: "Check the crate".to_owned(),
                model_id: None,
                reasoning: None,
                trust_rank: 0,
                tainted: false,
                payload_cas_hex: String::new(),
                created_ns: 0,
            },
            srx_proto::ChatNodeRecord {
                node_id: "n-2".to_owned(),
                session_id: "sid-plan-1".to_owned(),
                turn_index: 2,
                role: "assistant".to_owned(),
                content: concat!(
                    "# Summary\n",
                    "```rust\n",
                    "let x = 42;\n",
                    "```\n",
                    "- inspect `src/lib.rs`\n",
                    "> quote\n",
                    "<script>alert(1)</script>"
                )
                .to_owned(),
                model_id: Some("local-default".to_owned()),
                reasoning: Some("checked tree".to_owned()),
                trust_rank: 0,
                tainted: false,
                payload_cas_hex: String::new(),
                created_ns: 0,
            },
        ];
        let html = render_workspace_workbench_page(&WorkbenchPageModel {
            egress: EgressTier::AirgapLocal,
            session: &session,
            workspace_label: "sharbh",
            chat_sessions: &chat_sessions,
            active_session_id: "sid-plan-1",
            nodes: &nodes,
            notice: None,
        });
        let lower = html.to_ascii_lowercase();
        assert!(
            !lower.contains("<script"),
            "script tag leaked in workbench HTML"
        );
        assert!(
            !lower.contains("style="),
            "inline style leaked in workbench HTML"
        );
        assert!(html.contains("<option value=\"Plan\" selected>"));
        assert!(html.contains("action=\"/workspace/daemon/chat/update\""));
        assert!(html.contains("class=\"btn\" type=\"submit\" name=\"agent_mode\" value=\"Build\""));
        assert!(html.contains(
            "class=\"btn btn-primary\" type=\"submit\" name=\"agent_mode\" value=\"Plan\""
        ));
        assert!(html.contains("card card-spacer card-hi"));
        assert!(html.contains("badge badge-ok\">User</span>"));
        assert!(html.contains("<details><summary>Thinking</summary>"));
        assert!(html.contains("checked tree"));
        assert!(html.contains("<pre class=\"code-pre\"><code>"));
        assert!(html.contains("<span class=\"tok-"));
        assert!(html.contains("<ul><li>"));
        assert!(html.contains("<code>src/lib.rs</code>"));
        assert!(html.contains("<blockquote>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn web_sublime_wave7c_workbench_renders_highlights_minimap_status_and_no_inline_style_or_script()
     {
        let html = render_editor_workbench_page(&EditorWorkbenchView {
            egress: EgressTier::AirgapLocal,
            rel_path: "src/main.rs",
            content: "fn alpha() {}\nlet x = \"<script>alert(1)</script>\";\nlet y = alpha;\n",
            find_query: "alpha",
            find_case_sensitive: false,
            goto_line: Some(3),
            authenticated_file: true,
        });
        assert!(html.contains("data-island=\"srx-editor-wasm\""));
        assert!(html.contains("data-path=\"src/main.rs\""));
        assert!(html.contains("srx-ed-match-active"));
        assert!(html.contains("srx-ed-match"));
        assert!(html.contains("1/2"));
        assert!(html.contains("srx-ed-line-active\" data-line=\"3\""));
        assert!(html.contains("srx-ed-minimap"));
        assert!(html.contains("data-widget-id=\"editor-status-bar\""));
        assert!(html.contains("Ln 3, Col 1"));
        assert!(html.contains("Workspace buffer"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.to_ascii_lowercase().contains("style=\""));
        for forbidden in ["localStorage", "sessionStorage", "indexedDB"] {
            assert!(!html.contains(forbidden), "unexpected {forbidden}");
        }
        let css = build_app_css();
        assert!(css.contains(".srx-ed-shell"));
        assert!(css.contains(".srx-ed-match-active"));
        assert!(css.contains(".srx-ed-minimap"));
    }
}
