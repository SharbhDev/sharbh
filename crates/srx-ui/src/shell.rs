//! Desktop `DesktopShell` integrating `srx-kit`, `srx-editor`, `srx-icons`, and `srx-policy`.

use crate::backend::{GpuCircuitBreaker, RgbaFrame, SurfaceBackend, host_snapshot_from_sys};
use crate::daemon::{
    DaemonSnapshot, DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult, DesktopLiveState,
};
use crate::fonts::{ResolvedFontProfile, resolve_desktop_font_profile};
use crate::state::{SrxCapWriteReport, flush_srxcap_to_dir};
use srx_editor::KeymapMode;
use srx_icons::DefaultIconRegistry;
use srx_icons::theme::{
    ResolveInput, ResolvedTheme, Rgba8, TOKENS_SCHEMA_SHA256, ThemeFamily, ThemeId, ThemeResolver,
    ThemeSpec, spec_for,
};
use srx_kit::{
    A11yAdapter, AdaptiveFramePacer, BackdropMode, DEFAULT_REFRESH_MHZ, DefaultMcpAppHost,
    DefaultRenderGuard, DiffReviewController, EffectIntent, ExternalPressureEvent, FocusRegionRing,
    HeadlessDiffReview, HostCapabilitySnapshot, IntentEffect, KeybindingResolver, LayoutTree,
    LiveRegionPoliteness, MAX_SRXCAP_DIR_BYTES, McpAppHost, McpAppManifest, MorphPolicyEngine,
    MorphSliderState, MorphTransitionRecord, NormalizedTileGrid, OffscreenTargetBudget,
    OverlayDispatcher, PacingTier, PaneId, PaneKind, PartFlushReport, PartRegion, PartViewHost,
    PlanBoardModel, PlanProposalReviewModel, PowerSource, ProbeHealth, RenderBudget, RenderGuard,
    ShaderFaultBreaker, SlashDispatchEnvelope, SrxCapRing, SurfaceError, SwarmSlashCommand,
    ThermalLevel, ThrottledA11yAdapter, TierRange, TuiFallbackNode, UiIntent, UiStateStore,
    UiTelemetryEvent, UiTelemetrySink, WebGpuFailoverState, WorkspaceMode, YieldSignal,
    parse_swarm_slash_command,
};
use srx_policy::{LinearSecretMatcher, ReportPolicyError, validate_report_draft};
use srx_proto::{
    FidelityProfile, PlanProposalApplyResponse, PlanProposalBatch, ProtoVersion, ReportDraft,
    ReportValidationResult, SurfaceKind, UiEffectsYieldAck, UiEffectsYieldRequest, UiPressurePush,
};
use std::path::{Path, PathBuf};

/// Structured output emitted by `srx-ui --smoke-render`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeSummary {
    pub backend: &'static str,
    pub theme_slug: &'static str,
    pub mode: WorkspaceMode,
    pub kiosk_tv: bool,
    pub webview_count: usize,
    pub width: u32,
    pub height: u32,
    pub tick_hz_idle: u32,
    pub daemon_proto: ProtoVersion,
}

/// First-frame cold-start posture keeping sidecar font hashing, workspace scans, and daemon
/// attach off the critical path before frame 0 renders (`FF-175`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstFrameBootState {
    pub active_font_profile: crate::fonts::DesktopFontProfile,
    pub sidecar_fonts_verified: bool,
    pub workspace_scan_deferred: bool,
    pub daemon_attach_deferred: bool,
}

impl Default for FirstFrameBootState {
    fn default() -> Self {
        Self {
            active_font_profile: crate::fonts::DesktopFontProfile::SystemNative,
            sidecar_fonts_verified: false,
            workspace_scan_deferred: true,
            daemon_attach_deferred: true,
        }
    }
}

/// Pure-Rust desktop and TV kiosk shell built over [`SurfaceBackend`] (`ADR-0001`).
pub struct DesktopShell {
    pub layout: LayoutTree,
    pub mcp_host: DefaultMcpAppHost,
    pub overlays: OverlayDispatcher,
    pub keybindings: KeybindingResolver,
    pub ui_state: UiStateStore,
    pub icons: DefaultIconRegistry,
    pub icon_cache: crate::icons::IconPathCache,
    pub diff_review: HeadlessDiffReview,
    pub plan_board: PlanBoardModel,
    pub plan_viewport: srx_kit::PlanViewport,
    pub collapsed_plan_epics: Vec<String>,
    pub proposal_review: Option<PlanProposalReviewModel>,
    pub swarm_events: Vec<srx_proto::SwarmPushEvent>,
    pub last_swarm_event_seq: u64,
    pub keymap_mode: KeymapMode,
    pub render_guard: DefaultRenderGuard,
    pub tv_grid: NormalizedTileGrid,
    pub tv_focus: Option<u64>,
    pub gpu_breaker: GpuCircuitBreaker,
    pub web_failover: WebGpuFailoverState,
    pub daemon_snapshot: DaemonSnapshot,
    pub telemetry: SrxCapRing,
    pub pacer: AdaptiveFramePacer,
    pub morph_engine: MorphPolicyEngine,
    pub morph_slider: MorphSliderState,
    pub host_snapshot: HostCapabilitySnapshot,
    pub shader_breaker: ShaderFaultBreaker,
    pub offscreen_targets: OffscreenTargetBudget,
    pub last_ui_pressure: Option<UiPressurePush>,
    ui_pressure_dropped_total: u64,
    last_effect_intent: EffectIntent,
    backend: Box<dyn SurfaceBackend>,
    parts: PartViewHost,
    focus_ring: FocusRegionRing,
    a11y: ThrottledA11yAdapter,
    theme_id: ThemeId,
    theme_ref: srx_icons::community::ThemeRef,
    cvd_safe: bool,
    kiosk_tv: bool,
    workspace_trusted: bool,
    font_profile: ResolvedFontProfile,
    font_profile_epoch: u64,
    daemon_proto: ProtoVersion,
    daemon_client: Option<DesktopDaemonClient>,
    live_state: DesktopLiveState,
    ide: Option<Box<crate::ide::IdeWorkbenchController>>,
    subsystems: Option<Box<crate::subsystems::IdeSubsystemsState>>,
    pub airgap_view: srx_kit::AirgapSurfaceView,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    pub mesh_banner: srx_kit::MeshBannerState,
    pub identity_view: srx_kit::IdentityStatusView,
    pub identity_detail: srx_kit::IdentityDetailView,
    pub blob_view: srx_kit::BlobSurfaceView,
    pub ptc_trace: Option<srx_kit::PtcTraceViewModel>,
    pub tv_enrollment: Option<srx_kit::TvEnrollmentView>,
    pub boot_state: FirstFrameBootState,
    pub active_wait_handles: Vec<srx_proto::WaitHandleId>,
    pub distraction_free: bool,
}

fn default_tv_grid() -> NormalizedTileGrid {
    srx_kit::canonical_wallboard_grid()
}

impl DesktopShell {
    /// Creates a new desktop or TV kiosk shell with zero child WebViews.
    pub fn new(backend: Box<dyn SurfaceBackend>, kiosk_tv: bool, theme_id: ThemeId) -> Self {
        let backend_name = backend.name();
        let mut telemetry = SrxCapRing::default();
        telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "boot".to_owned(),
            detail: format!(
                "backend={backend_name} theme={} kiosk_tv={kiosk_tv}",
                theme_id.slug()
            ),
            pinned_startup: true,
        });
        let probes = srx_sys::detect_host_probes_fast();
        let host_snapshot =
            host_snapshot_from_sys(&probes, theme_id, BackdropMode::Auto, DEFAULT_REFRESH_MHZ);
        let tier_range = if kiosk_tv {
            TierRange::new(FidelityProfile::Flat, FidelityProfile::Flat)
        } else {
            TierRange::new(FidelityProfile::Flat, FidelityProfile::Optical)
        };
        let mut morph_engine = MorphPolicyEngine::new(tier_range);
        let startup_profile = morph_engine.active_profile();
        let startup_hz = (host_snapshot.display_refresh_mhz / 1_000).max(1);
        telemetry.record_morph_startup(MorphTransitionRecord {
            from: startup_profile,
            to: startup_profile,
            reason: None,
            cooldown_ms: 0,
            reported_display_hz: startup_hz,
            active_pacing_hz: if kiosk_tv { 2 } else { startup_hz },
            p99_frame_us: 0,
            frames_missed_deadline: 0,
            timestamp_ms: 0,
        });
        let mut morph_slider = MorphSliderState::default();
        let last_effect_intent = morph_engine.evaluate(&host_snapshot, &morph_slider, &[], 0);
        morph_slider.active_profile = last_effect_intent.profile;
        let layout = LayoutTree::new(1440);
        let parts = PartViewHost::for_layout(&layout, kiosk_tv);
        let focus_ring = FocusRegionRing::from_host(&parts);
        let a11y = ThrottledA11yAdapter::default();
        Self {
            layout,
            mcp_host: DefaultMcpAppHost::new(),
            overlays: OverlayDispatcher::new(),
            keybindings: KeybindingResolver::with_defaults(),
            ui_state: UiStateStore::default(),
            icons: DefaultIconRegistry::new(),
            icon_cache: crate::icons::IconPathCache::new(),
            diff_review: HeadlessDiffReview::default(),
            plan_board: PlanBoardModel::default(),
            plan_viewport: srx_kit::PlanViewport::default(),
            collapsed_plan_epics: Vec::new(),
            proposal_review: None,
            swarm_events: Vec::new(),
            last_swarm_event_seq: 0,
            keymap_mode: KeymapMode::Cua,
            render_guard: DefaultRenderGuard::default(),
            tv_grid: default_tv_grid(),
            tv_focus: Some(1),
            gpu_breaker: GpuCircuitBreaker::for_os(std::env::consts::OS),
            web_failover: WebGpuFailoverState::default(),
            daemon_snapshot: DaemonSnapshot::default(),
            telemetry,
            pacer: AdaptiveFramePacer::new(),
            morph_engine,
            morph_slider,
            host_snapshot,
            shader_breaker: ShaderFaultBreaker::new(),
            offscreen_targets: OffscreenTargetBudget::new(),
            last_ui_pressure: None,
            ui_pressure_dropped_total: 0,
            last_effect_intent,
            backend,
            parts,
            focus_ring,
            a11y,
            theme_id,
            theme_ref: srx_icons::community::ThemeRef::Builtin(theme_id),
            cvd_safe: false,
            kiosk_tv,
            workspace_trusted: false,
            font_profile: ResolvedFontProfile::default(),
            font_profile_epoch: 0,
            daemon_proto: ProtoVersion::CURRENT,
            daemon_client: None,
            live_state: DesktopLiveState::default(),
            ide: None,
            subsystems: None,
            airgap_view: srx_kit::AirgapSurfaceView::default(),
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            identity_view: srx_kit::IdentityStatusView::inactive(),
            identity_detail: srx_kit::IdentityDetailView::inactive(),
            blob_view: srx_kit::BlobSurfaceView::for_airgap_override(),
            ptc_trace: None,
            tv_enrollment: None,
            boot_state: FirstFrameBootState::default(),
            active_wait_handles: Vec::new(),
            distraction_free: false,
        }
    }

    /// Returns `true` when closing the window must prompt because `--wait` handles are active.
    #[must_use]
    pub fn quit_requires_wait_confirmation(&self) -> bool {
        !self.active_wait_handles.is_empty()
    }

    /// Registers a brokered `srx --wait` handle on this shell window.
    pub fn register_wait_handle(&mut self, handle: srx_proto::WaitHandleId) {
        if !self.active_wait_handles.contains(&handle) {
            self.active_wait_handles.push(handle);
        }
    }

    /// Releases a brokered `srx --wait` handle once its document closes.
    pub fn release_wait_handle(&mut self, handle: srx_proto::WaitHandleId) -> bool {
        let before = self.active_wait_handles.len();
        self.active_wait_handles.retain(|h| *h != handle);
        self.active_wait_handles.len() != before
    }

    /// Updates air-gap posture and clears active proximity state under `AirgapLocal`.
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

    /// Updates Shared Artifacts (`BlobSwarm`) view while enforcing `AirgapLocal` fail-closed override.
    pub fn set_blob_view(&mut self, mut view: srx_kit::BlobSurfaceView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.blob_view = srx_kit::BlobSurfaceView::for_airgap_override();
        } else {
            view.egress_tier = self.airgap_view.egress_tier;
            self.blob_view = view;
        }
    }

    /// Updates Sharbh Identity status while enforcing `AirgapLocal` fail-closed override.
    pub fn set_identity_view(&mut self, view: srx_kit::IdentityStatusView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.identity_view = view.with_airgap_override();
        } else {
            self.identity_view = view;
        }
    }

    /// Updates Sharbh Identity detail view while enforcing `AirgapLocal` and `TvKiosk` guards.
    pub fn set_identity_detail(&mut self, detail: srx_kit::IdentityDetailView) {
        let mut effective = if self.kiosk_tv {
            detail.for_kiosk()
        } else {
            detail
        };
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            effective = effective.with_airgap_override();
        }
        self.identity_view = effective.status.clone();
        self.identity_detail = effective;
    }

    /// Returns bounded, read-only Sharbh Identity detail lines (kiosk-filtered on TV kiosks).
    pub fn identity_detail_lines(&self) -> Vec<String> {
        if self.kiosk_tv {
            self.identity_detail.for_kiosk().plain_lines()
        } else {
            self.identity_detail.plain_lines()
        }
    }

    /// Applies a `PtcRunRep` onto the desktop or TV kiosk shell (`v0.2.0`).
    ///
    /// Interactive desktop pushes `Esc`-blocked `ApprovalCard` and `UndoToast` overlays.
    /// TV kiosk (`kiosk_tv == true`) clears those overlays and exposes only a read-only pill.
    pub fn apply_ptc_run_rep(&mut self, rep: &srx_proto::PtcRunRep) {
        let surface = if self.kiosk_tv {
            SurfaceKind::TvKiosk
        } else {
            SurfaceKind::DesktopGui
        };
        let vm = srx_kit::PtcTraceViewModel::from_run_rep(rep, surface, false);
        if self.kiosk_tv {
            while self.overlays.dismiss(srx_kit::OverlayKind::ApprovalCard) {}
            while self.overlays.dismiss(srx_kit::OverlayKind::UndoToast) {}
        } else {
            if vm.can_approve() && !self.overlays.contains(srx_kit::OverlayKind::ApprovalCard) {
                self.overlays.push(srx_kit::OverlayKind::ApprovalCard);
            }
            if vm.can_rollback() && !self.overlays.contains(srx_kit::OverlayKind::UndoToast) {
                self.overlays.push(srx_kit::OverlayKind::UndoToast);
            }
        }
        self.ptc_trace = Some(vm);
    }

    /// Returns the compact PTC `StatusBar` pill safe for TV kiosks (`INV-SURF-10`).
    #[must_use]
    pub fn ptc_status_pill(&self) -> Option<&srx_kit::PtcStatusPill> {
        self.ptc_trace.as_ref().map(|vm| &vm.status_pill)
    }

    /// Returns deduplicated workspace paths shown in `DiffDrawer` for the active PTC run.
    #[must_use]
    pub fn ptc_diff_drawer_paths(&self) -> Vec<String> {
        if self.kiosk_tv {
            return Vec::new();
        }
        let Some(vm) = self.ptc_trace.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(action) = vm.rollback_action.as_ref() {
            for p in &action.paths {
                if !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        for p in &vm.rolled_back_paths {
            if !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    }

    /// Toggles expansion of one PTC step row and returns a lazy `read_cas_span` request if needed.
    pub fn toggle_ptc_step(&mut self, step_index: u32) -> Option<srx_kit::PtcCasSpanRequest> {
        self.ptc_trace
            .as_mut()
            .and_then(|vm| vm.toggle_step_expanded(step_index))
    }

    /// Stores a lazily fetched `read_cas_span` chunk into the active PTC trace view model.
    pub fn apply_ptc_cas_span(&mut self, slot_id: u32, raw_text: &str, truncated: bool) {
        if let Some(vm) = self.ptc_trace.as_mut() {
            vm.apply_cas_span(slot_id, raw_text, truncated);
        }
    }

    /// Explicitly clears the pending PTC approval card after user Allow or Deny.
    pub fn dismiss_ptc_approval(&mut self) {
        if let Some(vm) = self.ptc_trace.as_mut() {
            vm.approval_banner = None;
        }
        let _ = self.overlays.dismiss(srx_kit::OverlayKind::ApprovalCard);
    }

    /// Explicitly dismisses the active PTC rollback `UndoToast`.
    pub fn dismiss_ptc_undo_toast(&mut self) {
        if let Some(vm) = self.ptc_trace.as_mut() {
            vm.rollback_action = None;
        }
        let _ = self.overlays.dismiss(srx_kit::OverlayKind::UndoToast);
    }

    /// Consumes the pending PTC approval banner and builds a `CMD_PTC_RESUME` request.
    pub fn take_ptc_resume_request(
        &mut self,
        session_id: srx_proto::SessionId,
        approved: bool,
    ) -> Option<srx_proto::PtcResumeReq> {
        if self.kiosk_tv {
            return None;
        }
        let req = self
            .ptc_trace
            .as_ref()
            .and_then(|vm| vm.build_resume_request(session_id, approved))?;
        self.dismiss_ptc_approval();
        Some(req)
    }

    /// Consumes the active PTC `UndoToast` rollback action and builds a `CMD_PTC_ROLLBACK` request.
    pub fn take_ptc_rollback_request(&mut self) -> Option<srx_proto::PtcRollbackReq> {
        if self.kiosk_tv {
            return None;
        }
        let req = self
            .ptc_trace
            .as_ref()
            .and_then(srx_kit::PtcTraceViewModel::build_rollback_request)?;
        self.dismiss_ptc_undo_toast();
        Some(req)
    }

    /// Builds a lazy `CMD_PTC_READ_SPAN` request for one spilled step row (disabled on `TvKiosk`).
    #[must_use]
    pub fn build_ptc_read_span_request(
        &self,
        session_id: srx_proto::SessionId,
        step_index: u32,
    ) -> Option<srx_proto::PtcReadSpanReq> {
        if self.kiosk_tv {
            return None;
        }
        self.ptc_trace
            .as_ref()
            .and_then(|vm| vm.build_read_span_request(session_id, step_index))
    }

    /// Sets or clears the read-only TV enrollment screen (`INV-SURF-10`).
    pub fn set_tv_enrollment(&mut self, view: Option<srx_kit::TvEnrollmentView>) {
        self.tv_enrollment = view;
    }

    /// Updates proximity posture while enforcing `AirgapLocal` fail-closed override.
    pub fn set_proximity_view(&mut self, view: srx_kit::ProximitySurfaceView) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.proximity_view = srx_kit::ProximitySurfaceView::for_airgap_override();
        } else {
            self.proximity_view = view;
        }
    }

    /// Updates compute-mesh posture while enforcing `AirgapLocal` fail-closed override.
    pub fn set_mesh_banner(&mut self, banner: srx_kit::MeshBannerState) {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            self.mesh_banner = srx_kit::MeshBannerState::for_airgap_override();
        } else {
            self.mesh_banner = banner;
        }
    }

    /// Returns active semantic posture badges (`AIRGAP:LOCAL`, `BLE:ACTIVE`, `MESH:*`).
    pub fn posture_badges(&self) -> Vec<String> {
        let mut badges = Vec::new();
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal {
            badges.push(srx_kit::AIRGAP_BADGE_LOCAL.to_owned());
        }
        if self.proximity_view.radio_active && !self.proximity_view.badge_label.is_empty() {
            badges.push(self.proximity_view.badge_label.clone());
        }
        if let Some(label) = self.mesh_banner.badge_label() {
            badges.push(label);
        }
        if let Some(label) = self.identity_view.badge_label() {
            badges.push(label);
        }
        if let Some(label) = self.blob_view.badge_label() {
            badges.push(label);
        }
        badges
    }

    /// Returns the compact DTN spool HUD badge when proximity radio is active outside `AirgapLocal`.
    pub fn dtn_spool_summary(&self) -> Option<String> {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
            || !self.proximity_view.radio_active
        {
            return None;
        }
        self.proximity_view.dtn_spool_summary()
    }

    /// Formats the single ambient quota pill label and alert flag for desktop chrome.
    pub fn format_quota_pill_label(summary: &srx_proto::QuotaSummaryResp) -> (String, bool) {
        let alert = summary.quarantined_accounts > 0 || summary.draining_accounts > 0;
        let Some(win) = summary.windows.first() else {
            if summary.quarantined_accounts > 0 {
                return (
                    format!("Quota: {} quarantined", summary.quarantined_accounts),
                    true,
                );
            }
            if summary.draining_accounts > 0 {
                return (
                    format!("Quota: {} draining", summary.draining_accounts),
                    true,
                );
            }
            return ("Quota: ready".to_owned(), false);
        };
        let short_kind = match win.window_kind.as_str() {
            "rolling_5h" => "5h",
            "rolling_7d" => "7d",
            "rolling_30d" => "30d",
            _ => "burst",
        };
        let provenance = match win.source.as_str() {
            "official_header" => "Measured",
            "local_ledger" => "Estimated",
            "reconciled" => "Reconciled",
            _ => "Estimated",
        };
        let remaining = match (win.remaining_tokens, win.remaining_requests) {
            (Some(t), _) if t >= 1_000 => format!("{}k tok", t / 1_000),
            (Some(t), _) => format!("{t} tok"),
            (None, Some(r)) => format!("{r} req"),
            (None, None) => "active".to_owned(),
        };
        let suffix = if summary.quarantined_accounts > 0 {
            format!(" · {}!", summary.quarantined_accounts)
        } else if summary.draining_accounts > 0 {
            " · drain".to_owned()
        } else {
            String::new()
        };
        (
            format!("{short_kind}: {remaining} ({provenance}){suffix}"),
            alert,
        )
    }

    /// Returns mandatory sanitized proximity disclosure lines while active outside `AirgapLocal`.
    pub fn proximity_disclosures(&self) -> Vec<String> {
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
            || !self.proximity_view.radio_active
        {
            return Vec::new();
        }
        let mut lines = vec![
            srx_kit::sanitize_lane_b_display(&self.proximity_view.hostname_exposure_warning),
            srx_kit::sanitize_lane_b_display(&self.proximity_view.controller_power_disclosure),
            srx_kit::sanitize_lane_b_display(&format!(
                "TTL remaining: {}s",
                self.proximity_view.ttl_remaining_secs
            )),
            srx_kit::sanitize_lane_b_display(&self.proximity_view.oversize_fallback_hint),
        ];
        if self.proximity_view.transport_mode.is_some()
            && let Some(summary) = self.dtn_spool_summary()
        {
            lines.push(srx_kit::sanitize_lane_b_display(&summary));
        }
        lines
    }

    /// Resolves and verifies a desktop font profile against `search_dirs` (`VER-SURF-64`).
    pub fn apply_font_profile(
        &mut self,
        raw_slug: &str,
        search_dirs: &[PathBuf],
    ) -> &ResolvedFontProfile {
        let resolved = resolve_desktop_font_profile(raw_slug, search_dirs);
        self.apply_resolved_font_profile(resolved)
    }

    /// Installs an already-resolved font profile (e.g. from background verification) and bumps
    /// `font_profile_epoch` when resolved font metrics change.
    pub fn apply_resolved_font_profile(
        &mut self,
        resolved: ResolvedFontProfile,
    ) -> &ResolvedFontProfile {
        let fallback = resolved.fallback_reason.map_or("none", |r| r.as_str());
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "fonts".to_owned(),
            detail: format!(
                "requested={} effective={} sidecars={} fallback={fallback}",
                resolved.requested.as_str(),
                resolved.effective.as_str(),
                resolved.sidecar_fonts.len(),
            ),
            pinned_startup: false,
        });
        if resolved.effective != self.font_profile.effective
            || resolved.mono_family != self.font_profile.mono_family
            || resolved.ui_family != self.font_profile.ui_family
            || resolved.sidecar_fonts.len() != self.font_profile.sidecar_fonts.len()
        {
            self.font_profile_epoch = self.font_profile_epoch.wrapping_add(1);
        }
        self.boot_state.active_font_profile = resolved.effective;
        self.boot_state.sidecar_fonts_verified = true;
        self.font_profile = resolved;
        &self.font_profile
    }

    /// Cycles through built-in desktop font profiles (`VER-SURF-64`).
    pub fn cycle_font_profile(&mut self, search_dirs: &[PathBuf]) -> &ResolvedFontProfile {
        use crate::fonts::DesktopFontProfile;
        let next = match self.font_profile.requested {
            DesktopFontProfile::SystemNative => DesktopFontProfile::SharbhNf,
            DesktopFontProfile::SharbhNf => DesktopFontProfile::SharbhNfMono,
            DesktopFontProfile::SharbhNfMono => DesktopFontProfile::SharbhGo,
            DesktopFontProfile::SharbhGo | DesktopFontProfile::Custom => {
                DesktopFontProfile::SystemNative
            }
        };
        self.apply_font_profile(next.as_str(), search_dirs)
    }

    /// Returns the currently resolved desktop font profile metadata.
    #[must_use]
    pub const fn font_profile(&self) -> &ResolvedFontProfile {
        &self.font_profile
    }

    /// Returns the monotonic generation bumped when resolved font profile metrics change.
    #[must_use]
    pub const fn font_profile_epoch(&self) -> u64 {
        self.font_profile_epoch
    }

    /// Resolves the active 4-tier pacing mode for this shell (`prangri/design/renderer.md` Section 4).
    pub const fn pacing_tier(
        &self,
        dormant: bool,
        interactive: bool,
        background_stream: bool,
    ) -> PacingTier {
        AdaptiveFramePacer::resolve_tier(dormant, self.kiosk_tv, interactive, background_stream)
    }

    /// Resolves the active 4-tier pacing mode using the display-native refresh rate in millihertz.
    pub const fn pacing_tier_native(
        &self,
        dormant: bool,
        interactive: bool,
        background_stream: bool,
        refresh_mhz: u32,
    ) -> PacingTier {
        AdaptiveFramePacer::resolve_tier_native(
            dormant,
            self.kiosk_tv,
            interactive,
            background_stream,
            refresh_mhz,
        )
    }

    /// Returns the most recently evaluated adaptive fidelity [`EffectIntent`].
    pub const fn active_effect_intent(&self) -> EffectIntent {
        self.last_effect_intent
    }

    /// Evaluates adaptive fidelity policy and drains new transitions into `SrxCapRing`.
    pub fn evaluate_morph(&mut self, now_ms: u64) -> EffectIntent {
        let pressure_event = self
            .last_ui_pressure
            .as_ref()
            .map(|p| ExternalPressureEvent {
                seq: p.seq,
                psi_some_avg10_bps: p.psi_some_avg10_bps,
                available_bytes: p.available_bytes,
                llm_active: p.llm_active,
            });
        let pressure_slice = pressure_event.as_slice();
        let intent = self.morph_engine.evaluate(
            &self.host_snapshot,
            &self.morph_slider,
            pressure_slice,
            now_ms,
        );
        self.morph_slider.active_profile = intent.profile;
        self.morph_slider.clamped_ceiling = self.morph_engine.last_clamped_ceiling();
        self.morph_slider.clamp_reason = self.morph_engine.last_clamp_reason();
        self.last_effect_intent = intent;
        for rec in self.morph_engine.drain_transitions() {
            self.telemetry.record_morph_transition(rec);
        }
        intent
    }

    /// Records one active rendered frame duration in microseconds and re-evaluates morph policy.
    pub fn record_frame_time_us(&mut self, frame_us: u64, now_ms: u64) -> EffectIntent {
        self.morph_engine.record_frame_time_us(frame_us, now_ms);
        self.evaluate_morph(now_ms)
    }

    /// Updates the Morph Level Slider and re-evaluates policy (read-only on TV kiosks).
    pub fn set_morph_slider(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<FidelityProfile>,
        now_ms: u64,
    ) -> Result<EffectIntent, SurfaceError> {
        if self.kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        // When explicitly opting into Auto/Balanced/Full at startup (t = 0) from the
        // minimal F2 Flat default, re-seed MorphPolicyEngine so CLI overrides take effect
        // immediately while preserving conservative Balanced startup clamping.
        if now_ms == 0
            && (auto
                || matches!(
                    preferred_profile,
                    Some(
                        FidelityProfile::Balanced
                            | FidelityProfile::Layered
                            | FidelityProfile::Optical
                    )
                ))
            && self.morph_engine.active_profile() == FidelityProfile::Flat
        {
            self.morph_engine = MorphPolicyEngine::new(TierRange::new(
                FidelityProfile::Flat,
                FidelityProfile::Optical,
            ));
        }
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct.min(100);
        self.morph_slider.preferred_profile = if auto { None } else { preferred_profile };
        self.morph_engine.reset_backoff();
        let intent = self.evaluate_morph(now_ms);
        let mode_label = if auto { "auto" } else { "manual" };
        let msg = format!("Morph: {} ({mode_label})", intent.profile.as_str());
        self.announce_live_region(LiveRegionPoliteness::Polite, &msg);
        Ok(intent)
    }

    /// Applies a Phase-B cooperative `UiEffectsYieldRequest` and reclaims offscreen targets.
    pub fn handle_ui_effects_yield(
        &mut self,
        req: &UiEffectsYieldRequest,
        now_ms: u64,
    ) -> UiEffectsYieldAck {
        let reclaimed_bytes = if req.reclaim_offscreen_targets {
            self.offscreen_targets.reclaim_all()
        } else {
            0
        };
        self.morph_engine.apply_yield_signal(YieldSignal {
            seq: req.seq,
            deadline_ms: 0,
            target_ceiling: if req.reclaim_offscreen_targets {
                FidelityProfile::Flat
            } else {
                FidelityProfile::Balanced
            },
        });
        let intent = self.evaluate_morph(now_ms);
        UiEffectsYieldAck {
            seq: req.seq,
            reclaimed_bytes,
            active_profile: intent.profile,
            effects_paused: req.reclaim_offscreen_targets || intent.effect_mix_bps == 0,
        }
    }

    /// Reclaims offscreen targets locally and confirms the ack with `srxd` when attached.
    pub fn report_ui_effects_yield(
        &mut self,
        req: &UiEffectsYieldRequest,
        now_ms: u64,
    ) -> Result<UiEffectsYieldAck, SurfaceError> {
        let ack = self.handle_ui_effects_yield(req, now_ms);
        if let Some(client) = self.daemon_client.clone() {
            client.report_ui_effects_yield_ack(&ack)
        } else {
            Ok(ack)
        }
    }

    /// Applies a live `UiPressurePush` from `srxd`, deduplicating replayed sequence numbers.
    pub fn apply_ui_pressure_push(
        &mut self,
        push: UiPressurePush,
        now_ms: u64,
    ) -> Option<EffectIntent> {
        if push.seq > 0
            && self
                .last_ui_pressure
                .as_ref()
                .is_some_and(|prev| push.seq <= prev.seq)
        {
            self.record_ui_pressure_drop(1);
            return None;
        }
        self.last_ui_pressure = Some(push);
        Some(self.evaluate_morph(now_ms))
    }

    /// Increments the local UI pressure frame drop counter.
    pub fn record_ui_pressure_drop(&mut self, count: u64) {
        self.ui_pressure_dropped_total = self.ui_pressure_dropped_total.saturating_add(count);
    }

    /// Updates OS accessibility motion/transparency flags and re-evaluates morph policy.
    pub fn update_platform_accessibility(
        &mut self,
        reduced_motion: bool,
        reduced_transparency: bool,
        now_ms: u64,
    ) -> EffectIntent {
        self.host_snapshot.os_reduced_motion = reduced_motion;
        self.host_snapshot.os_reduced_transparency = reduced_transparency;
        self.host_snapshot.health.accessibility = ProbeHealth::Live;
        if reduced_transparency {
            self.host_snapshot.supports_verified_backdrop_blur = false;
        }
        self.evaluate_morph(now_ms)
    }

    /// Returns a pure-data snapshot of morph fidelity, clamping, probes, and dropped frames.
    pub fn morph_diagnostics_snapshot(&self) -> srx_kit::MorphDiagnosticsSnapshot {
        self.morph_engine.diagnostics_snapshot(
            &self.host_snapshot,
            &self.morph_slider,
            self.ui_pressure_dropped_total,
        )
    }

    /// Polls live `CMD_UI_PRESSURE_SUBSCRIBE` push frames from the attached `srxd` client.
    pub fn poll_ui_pressure(
        &mut self,
        timeout: std::time::Duration,
        now_ms: u64,
    ) -> Result<usize, SurfaceError> {
        let Some(client) = self.daemon_client.clone() else {
            return Err(SurfaceError::Platform("daemon not attached".to_owned()));
        };
        let events = client.subscribe_ui_pressure(timeout)?;
        let mut applied = 0usize;
        for ev in events {
            if self.apply_ui_pressure_push(ev, now_ms).is_some() {
                applied = applied.saturating_add(1);
            }
        }
        Ok(applied)
    }

    /// Updates the creation-latched `BackdropMode` preference and re-evaluates policy.
    ///
    /// Returns `Err(SurfaceError::TvKioskReadOnly)` on read-only TV kiosks.
    pub fn set_backdrop_mode(
        &mut self,
        mode: BackdropMode,
        now_ms: u64,
    ) -> Result<EffectIntent, SurfaceError> {
        if self.kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.host_snapshot.backdrop_mode = mode;
        self.morph_engine.reset_backoff();
        let intent = self.evaluate_morph(now_ms);
        let msg = format!("Backdrop: {} (next window)", mode.as_str());
        self.announce_live_region(LiveRegionPoliteness::Polite, &msg);
        Ok(intent)
    }

    /// Converts a platform frame interval into millihertz clamped to `1..=1000 Hz`.
    pub fn refresh_mhz_from_interval(interval: std::time::Duration) -> u32 {
        let nanos = interval.as_nanos();
        if nanos == 0 {
            return DEFAULT_REFRESH_MHZ;
        }
        let mhz = 1_000_000_000_000u128 / nanos;
        mhz.clamp(1_000, 1_000_000) as u32
    }

    /// Updates the live display refresh rate in millihertz and re-evaluates morph policy.
    pub fn update_display_refresh_mhz(&mut self, refresh_mhz: u32, now_ms: u64) -> EffectIntent {
        self.host_snapshot.display_refresh_mhz = if refresh_mhz == 0 {
            DEFAULT_REFRESH_MHZ
        } else {
            refresh_mhz
        };
        self.host_snapshot.health.display = ProbeHealth::Live;
        self.evaluate_morph(now_ms)
    }

    /// Updates the live platform thermal state and re-evaluates morph policy.
    pub fn update_platform_thermal_state(
        &mut self,
        thermal: ThermalLevel,
        now_ms: u64,
    ) -> EffectIntent {
        self.host_snapshot.thermal_state = thermal;
        self.host_snapshot.health.thermal = ProbeHealth::Live;
        self.evaluate_morph(now_ms)
    }

    /// Updates the live platform low-power state, restoring `srx-sys` power probes when cleared.
    pub fn update_platform_low_power(&mut self, low_power: bool, now_ms: u64) -> EffectIntent {
        if low_power {
            self.host_snapshot.power_source = PowerSource::LowPower;
            self.host_snapshot.health.power = ProbeHealth::Live;
        } else if self.host_snapshot.power_source == PowerSource::LowPower {
            let probes = srx_sys::detect_host_probes();
            self.host_snapshot.power_source = match probes.power_state {
                srx_sys::RawPowerState::Ac => PowerSource::Ac,
                srx_sys::RawPowerState::Battery => PowerSource::Battery,
                srx_sys::RawPowerState::LowPower => PowerSource::LowPower,
                srx_sys::RawPowerState::Unknown => PowerSource::Unknown,
            };
            self.host_snapshot.health.power = match probes.power_status {
                srx_sys::RawProbeStatus::Live => ProbeHealth::Live,
                srx_sys::RawProbeStatus::Degraded => ProbeHealth::Degraded,
                srx_sys::RawProbeStatus::Unsupported => ProbeHealth::Unsupported,
            };
        }
        self.evaluate_morph(now_ms)
    }

    /// Runs full OS hardware/power/thermal probes off the frame-0 path and re-evaluates morph policy.
    pub fn refresh_host_probes(&mut self, now_ms: u64) -> EffectIntent {
        let probes = srx_sys::detect_host_probes();
        self.host_snapshot = host_snapshot_from_sys(
            &probes,
            self.theme_id,
            self.host_snapshot.backdrop_mode,
            self.host_snapshot.display_refresh_mhz,
        );
        self.evaluate_morph(now_ms)
    }

    /// Formats the active fidelity profile, mode, display refresh rate, and backdrop setting.
    pub fn morph_summary_line(&self) -> String {
        let p = self.morph_engine.active_profile();
        let profile = format!("{} {}", p.short_code(), p.label());
        let mode = if self.morph_slider.auto {
            "Auto"
        } else {
            "Manual"
        };
        let refresh_hz = self.host_snapshot.display_refresh_mhz / 1_000;
        let backdrop = self.host_snapshot.backdrop_mode.as_str();
        format!("{profile} · {mode} · {refresh_hz} Hz · {backdrop}")
    }

    /// Formats the compact status-bar fidelity chip for wide or narrow desktop viewports.
    pub fn morph_status_chip(&self, narrow_desktop: bool) -> String {
        let profile = self.morph_engine.active_profile();
        if narrow_desktop {
            let tier = profile.short_code();
            if self.morph_slider.auto {
                format!("FX: A-{tier}")
            } else {
                format!("FX: {tier}")
            }
        } else {
            let label = profile.label();
            if self.morph_slider.auto {
                format!("FX: Auto ({label})")
            } else {
                format!("FX: {label}")
            }
        }
    }

    /// Atomically flushes scrubbed `.srxcap` telemetry to `dir/filename` (`INV-GUI-11`).
    pub fn flush_telemetry(
        &self,
        dir: &Path,
        filename: &str,
    ) -> Result<SrxCapWriteReport, SurfaceError> {
        flush_srxcap_to_dir(dir, filename, &self.telemetry, MAX_SRXCAP_DIR_BYTES)
    }

    /// Records one live swarm push event inside a bounded 64-entry ring, deduplicating replays.
    pub fn apply_swarm_push(&mut self, ev: srx_proto::SwarmPushEvent) -> bool {
        const MAX_UI_SWARM_EVENTS: usize = 64;
        if ev.seq > 0 && ev.seq <= self.last_swarm_event_seq {
            return false;
        }
        self.last_swarm_event_seq = self.last_swarm_event_seq.max(ev.seq);
        while self.swarm_events.len() >= MAX_UI_SWARM_EVENTS {
            self.swarm_events.remove(0);
        }
        self.swarm_events.push(ev);
        true
    }

    /// Attaches a live `srxd` IPC client targeting `state_dir`.
    pub fn attach_daemon(&mut self, state_dir: PathBuf) {
        self.daemon_client = Some(DesktopDaemonClient::new(state_dir));
    }

    /// Returns the attached `srxd` state directory, if configured.
    pub fn daemon_state_dir(&self) -> Option<PathBuf> {
        self.daemon_client
            .as_ref()
            .map(|c| c.state_dir().to_path_buf())
    }

    /// Returns the most recently synced live daemon snapshot.
    pub fn live_state(&self) -> &DesktopLiveState {
        &self.live_state
    }

    #[cfg(all(test, any(feature = "gpui-native", feature = "gpui-headless")))]
    pub(crate) fn set_live_state_for_test(&mut self, state: DesktopLiveState) {
        self.live_state = state;
    }

    fn apply_daemon_posture(
        &mut self,
        egress_tier: Option<srx_proto::EgressTier>,
        proximity: srx_kit::ProximitySurfaceView,
        mesh_banner: srx_kit::MeshBannerState,
        identity_view: srx_kit::IdentityStatusView,
        identity_detail: srx_kit::IdentityDetailView,
        blob_view: srx_kit::BlobSurfaceView,
    ) {
        self.set_airgap_posture(
            egress_tier.unwrap_or(srx_proto::EgressTier::AirgapLocal),
            srx_proto::HostRadioAdvisory::Partial,
        );
        self.set_proximity_view(proximity);
        self.set_mesh_banner(mesh_banner);
        if identity_detail.status.active {
            self.set_identity_detail(identity_detail);
        } else {
            self.set_identity_view(identity_view);
            let fallback_detail = srx_kit::IdentityDetailView {
                status: self.identity_view.clone(),
                ..srx_kit::IdentityDetailView::inactive()
            };
            self.identity_detail = if self.kiosk_tv {
                fallback_detail.for_kiosk()
            } else {
                fallback_detail
            };
        }
        self.set_blob_view(blob_view);
    }

    /// Applies a [`DesktopLiveState`] snapshot fetched off the UI thread.
    pub fn apply_live_state_snapshot(&mut self, state: DesktopLiveState) -> &DesktopLiveState {
        self.daemon_proto = state.daemon_proto;
        self.apply_daemon_posture(
            state.egress_tier,
            state.proximity_view.clone(),
            state.mesh_banner.clone(),
            state.identity_view.clone(),
            state.identity_detail.clone(),
            state.blob_view.clone(),
        );
        self.daemon_snapshot = state.to_snapshot();
        self.live_state = state;
        self.boot_state.daemon_attach_deferred = false;
        &self.live_state
    }

    /// Pulls fresh live state from the attached `srxd` daemon.
    pub fn sync_daemon(&mut self) -> Result<&DesktopLiveState, SurfaceError> {
        let Some(client) = &self.daemon_client else {
            return Err(SurfaceError::Platform("daemon not attached".to_owned()));
        };
        let state = client.refresh()?;
        Ok(self.apply_live_state_snapshot(state))
    }

    /// Dispatches one ORCA-parity live daemon action with TV kiosk read-only enforcement.
    pub fn dispatch_live_action(
        &mut self,
        action: DesktopLiveAction,
    ) -> Result<DesktopLiveResult, SurfaceError> {
        if self.kiosk_tv
            && (action.is_mutating() || matches!(action, DesktopLiveAction::BlobExplain(_)))
        {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.airgap_view.egress_tier == srx_proto::EgressTier::AirgapLocal
            && matches!(action, DesktopLiveAction::IdFederationBind(_))
        {
            return Err(SurfaceError::Platform(
                "Federation bind is blocked under AirgapLocal egress tier.".to_owned(),
            ));
        }
        let Some(client) = self.daemon_client.clone() else {
            return Err(SurfaceError::Platform("daemon not attached".to_owned()));
        };
        let is_refresh = matches!(action, DesktopLiveAction::Refresh);
        let result = client.execute(action)?;
        if is_refresh && let DesktopLiveResult::Snapshot(ref snapshot) = result {
            self.daemon_proto = snapshot.daemon_proto;
            self.apply_daemon_posture(
                snapshot.egress_tier,
                snapshot.proximity_view.clone(),
                snapshot.mesh_banner.clone(),
                snapshot.identity_view.clone(),
                snapshot.identity_detail.clone(),
                snapshot.blob_view.clone(),
            );
            self.daemon_snapshot = snapshot.to_snapshot();
            self.live_state = snapshot.as_ref().clone();
        }
        match result {
            DesktopLiveResult::PlanProposal(ref resp) => {
                self.open_proposal_review(resp.batch.clone(), None);
            }
            DesktopLiveResult::PlanProposalApplied(PlanProposalApplyResponse::Applied {
                ..
            }) => {
                self.discard_proposal_review();
            }
            DesktopLiveResult::MeshBanner(ref banner) => {
                self.set_mesh_banner(banner.clone());
            }
            DesktopLiveResult::BlobSurface(ref view) => {
                self.set_blob_view(view.clone());
            }
            _ => {}
        }
        Ok(result)
    }

    /// Validates and applies the active `PlanProposalReviewModel` against the attached `srxd`.
    pub fn apply_active_proposal(
        &mut self,
        refreshed_batch: Option<PlanProposalBatch>,
    ) -> Result<PlanProposalApplyResponse, SurfaceError> {
        if self.kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let apply_req = {
            let Some(review) = self.proposal_review.as_ref() else {
                return Err(SurfaceError::Platform(
                    "no active proposal review".to_owned(),
                ));
            };
            review.build_apply_request(refreshed_batch)?
        };
        match self.dispatch_live_action(DesktopLiveAction::ApplyPlanProposal(apply_req))? {
            DesktopLiveResult::PlanProposalApplied(resp) => Ok(resp),
            other => Err(SurfaceError::Platform(format!(
                "unexpected apply response: {other:?}"
            ))),
        }
    }

    /// Dispatches a typed [`UiIntent`] through the shell `StranglerSeam`.
    pub fn dispatch_intent(&mut self, intent: UiIntent) -> Result<IntentEffect, SurfaceError> {
        if self.kiosk_tv && intent.is_mutating() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let effect = match intent {
            UiIntent::MorphWorkspace => IntentEffect::WorkspaceMorphed(self.morph_workspace()),
            UiIntent::OpenOverlay(kind) => {
                self.overlays.push(kind);
                IntentEffect::OverlayOpened {
                    depth: self.overlays.len(),
                    webview_occluded: self.overlays.webview_occluded(),
                }
            }
            UiIntent::DismissTopOverlay => {
                IntentEffect::OverlayDismissed(self.overlays.handle_escape())
            }
            UiIntent::SetDiffScope(mode) => {
                self.diff_review.set_scope(mode);
                self.parts.mark_dirty(PartRegion::DiffDrawer);
                IntentEffect::DiffScopeChanged(mode)
            }
            UiIntent::SwitchKeymap(mode) => {
                self.keymap_mode = mode;
                self.parts.mark_dirty(PartRegion::StatusBar);
                IntentEffect::KeymapSwitched(mode)
            }
            UiIntent::TvNavigate(dir) => {
                if let Some(current) = self.tv_focus
                    && let Some(next) = self.tv_grid.navigate(current, dir)
                    && next != current
                {
                    self.tv_focus = Some(next);
                    self.a11y.flush_focus_change(next);
                }
                IntentEffect::TvFocusMoved(self.tv_focus)
            }
            UiIntent::CycleFocusLandmark { reverse } => {
                IntentEffect::LandmarkFocused(self.cycle_focus_landmark(reverse)?)
            }
            UiIntent::ReportGpuReset { now_sec } => {
                let tripped = self.gpu_breaker.record_reset(now_sec);
                if tripped {
                    self.telemetry.record(UiTelemetryEvent {
                        timestamp_sec: now_sec,
                        category: "gpu_breaker".to_owned(),
                        detail: format!("fallback={}", self.gpu_breaker.active_backend().as_str()),
                        pinned_startup: false,
                    });
                }
                IntentEffect::GpuBreakerState { tripped }
            }
            UiIntent::ForceWebCanvas2d => {
                self.web_failover.force_canvas2d();
                IntentEffect::WebFallbackForced(self.web_failover.backend)
            }
        };
        Ok(effect)
    }

    /// Returns a read-only reference to the 6-slot part host.
    pub const fn parts(&self) -> &PartViewHost {
        &self.parts
    }

    /// Returns a read-only reference to the landmark focus ring.
    pub const fn focus_ring(&self) -> &FocusRegionRing {
        &self.focus_ring
    }

    /// Returns a read-only reference to the `AccessKit` adapter.
    pub const fn a11y(&self) -> &ThrottledA11yAdapter {
        &self.a11y
    }

    /// Returns the active compiled theme identifier.
    pub const fn theme_id(&self) -> ThemeId {
        self.theme_id
    }

    /// Resets per-cycle paint counters before the host flushes dirty workbench parts.
    pub fn begin_render_cycle(&mut self) {
        self.render_guard.reset_counters();
    }

    /// Marks one workbench region dirty. The flag stays latched while hidden.
    pub fn mark_part_dirty(&mut self, region: PartRegion) {
        self.parts.mark_dirty(region);
    }

    /// Flushes visible dirty workbench parts against `render_guard`. Does not reset counters.
    pub fn flush_dirty_parts(
        &mut self,
        budget: &RenderBudget,
    ) -> Result<PartFlushReport, SurfaceError> {
        self.parts.flush_dirty(&mut self.render_guard, budget)
    }

    /// Cycles landmark focus forward or backward (`F6` / `Shift+F6`).
    ///
    /// Denies mutation on read-only TV kiosks and yields `Ok(None)` when a modal overlay traps focus.
    pub fn cycle_focus_landmark(
        &mut self,
        reverse: bool,
    ) -> Result<Option<PartRegion>, SurfaceError> {
        if self.kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.overlays.has_focus_trap() {
            return Ok(None);
        }
        let next = self.focus_ring.cycle(reverse);
        if let Some(region) = next {
            let started = std::time::Instant::now();
            self.a11y.flush_focus_change(region.node_id());
            let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            self.a11y.record_interactive_flush_us(elapsed_us);
        }
        Ok(next)
    }

    /// Sanitizes and enqueues a live-region announcement on the shell `AccessKit` adapter.
    pub fn announce_live_region(
        &mut self,
        politeness: LiveRegionPoliteness,
        raw: &str,
    ) -> Option<u64> {
        let started = (politeness == LiveRegionPoliteness::Assertive).then(std::time::Instant::now);
        let seq = self.a11y.announce_live_region(politeness, raw);
        if let Some(t0) = started {
            let elapsed_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            self.a11y.record_interactive_flush_us(elapsed_us);
        }
        seq
    }

    /// Enqueues a streaming `AccessKit` semantic block onto the shell adapter (`INV-SURF-12`).
    pub fn enqueue_a11y_stream_block(&mut self, block: srx_kit::A11ySemanticBlock) {
        self.a11y.enqueue_semantic_block(block);
    }

    /// Flushes queued streaming `AccessKit` blocks when the `10–15 Hz` interval has elapsed.
    pub fn flush_a11y_stream_if_due(&mut self, now_ms: u64) -> bool {
        self.a11y.flush_if_due(now_ms)
    }

    /// Records an observed interactive `AccessKit` flush duration in microseconds.
    pub fn record_a11y_interactive_flush_us(&mut self, elapsed_us: u64) {
        self.a11y.record_interactive_flush_us(elapsed_us);
    }

    /// Evaluates the shell `AccessKit` cadence and interactive flush latency gate (`DEF-005`).
    pub fn evaluate_a11y_latency_gate(
        &self,
        budget: &srx_kit::A11yLatencyBudget,
    ) -> srx_kit::A11yLatencyReport {
        self.a11y.evaluate_latency_gate(budget)
    }

    /// Returns the high-contrast border token when an HC theme is active.
    pub fn high_contrast_border(&self) -> Option<Rgba8> {
        self.theme_ref
            .is_high_contrast()
            .then(|| self.active_palette().chrome().border_default)
    }

    /// Synchronizes workspace mode, pane visibility, parts, and focus ring. Does not increment `morph_count`.
    ///
    /// Performs no change on read-only TV kiosks (`INV-SURF-10`).
    pub fn sync_layout_mode(&mut self, mode: WorkspaceMode) {
        if self.kiosk_tv {
            return;
        }
        let changed = self.layout.mode != mode;
        self.layout.mode = mode;
        self.ui_state.mode = mode;
        for pane in &mut self.layout.panes {
            pane.visible = matches!(
                (mode, pane.kind),
                (
                    WorkspaceMode::ThreadFirst,
                    PaneKind::ThreadTimeline | PaneKind::DiffReview
                ) | (
                    WorkspaceMode::IdeFull,
                    PaneKind::Editor | PaneKind::Terminal | PaneKind::DiffReview,
                )
            );
        }
        self.parts.sync_visibility(&self.layout, self.kiosk_tv);
        self.focus_ring.sync_visible(self.parts.visible_regions());
        if changed {
            for region in self.parts.visible_regions() {
                self.parts.mark_dirty(region);
            }
        }
    }

    /// Records a pane paint and asserts the active [`RenderBudget`].
    pub fn record_pane_paint(
        &mut self,
        pane: PaneId,
        kind: PaneKind,
        damaged_area_px: u64,
        budget: &RenderBudget,
    ) -> Result<(), SurfaceError> {
        self.render_guard.record_paint(pane, kind, damaged_area_px);
        self.render_guard.assert_budget(pane, budget)
    }

    /// Toggles workspace mode (`ThreadFirst` or `IdeFull`) and keeps pane identity (`VER-SURF-26`).
    ///
    /// Returns the unchanged mode on read-only TV kiosks (`INV-SURF-10`).
    pub fn morph_workspace(&mut self) -> WorkspaceMode {
        if self.kiosk_tv {
            return self.layout.mode;
        }
        let next = self.layout.morph();
        self.ui_state.mode = next;
        self.parts.sync_visibility(&self.layout, self.kiosk_tv);
        self.focus_ring.sync_visible(self.parts.visible_regions());
        for region in self.parts.visible_regions() {
            self.parts.mark_dirty(region);
        }
        let label = match next {
            WorkspaceMode::ThreadFirst => "Layout: ThreadFirst",
            WorkspaceMode::IdeFull => "Layout: IdeFull",
        };
        let _ = self
            .a11y
            .announce_live_region(LiveRegionPoliteness::Polite, label);
        next
    }

    /// Mounts an `MCP Apps` widget using native `tui_fallback` nodes (`0` WebViews in `v0.1.0`).
    pub fn mount_mcp_app(
        &mut self,
        manifest: McpAppManifest,
    ) -> Result<(u64, Vec<TuiFallbackNode>), SurfaceError> {
        let fallback = manifest.tui_fallback.clone();
        let mount_id = self.mcp_host.mount(manifest)?;
        Ok((mount_id, fallback))
    }

    /// Negotiates daemon protocol after a restart, rejecting `N-2` or incompatible peers.
    pub fn handle_daemon_restart(
        &mut self,
        peer_min: ProtoVersion,
        peer_max: ProtoVersion,
    ) -> Result<ProtoVersion, SurfaceError> {
        let chosen = ProtoVersion::CURRENT
            .negotiate_local_n1(peer_min, peer_max)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.daemon_proto = chosen;
        Ok(chosen)
    }

    /// Loads `ui-state.v1.json` safely or rotates to a clean default on corruption or repo mismatch.
    pub fn load_or_rotate_ui_state(bytes: &[u8], expected_repo_hash: [u8; 32]) -> UiStateStore {
        if let Ok(state) = UiStateStore::decode_bounded(bytes)
            && state.repo_root_hash == expected_repo_hash
        {
            return state;
        }
        UiStateStore {
            repo_root_hash: expected_repo_hash,
            ..UiStateStore::default()
        }
    }

    /// Redacts `<REPO>`/`<HOME>`, blocks TV kiosk submissions, and scrubs secrets for `/report`.
    pub fn prepare_report_draft(
        &self,
        draft: &mut ReportDraft,
        repo_root: &str,
        home_dir: &str,
    ) -> Result<ReportValidationResult, SurfaceError> {
        if self.kiosk_tv || draft.surface == SurfaceKind::TvKiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let repo_trimmed = repo_root.trim_end_matches('/');
        if !repo_trimmed.is_empty() && repo_trimmed != "/" {
            draft.title = draft.title.replace(repo_trimmed, "<REPO>");
            draft.rendered_body = draft.rendered_body.replace(repo_trimmed, "<REPO>");
            if let Some(scope) = &mut draft.crate_scope {
                *scope = scope.replace(repo_trimmed, "<REPO>");
            }
            for label in &mut draft.labels {
                *label = label.replace(repo_trimmed, "<REPO>");
            }
        }
        let home_trimmed = home_dir.trim_end_matches('/');
        if !home_trimmed.is_empty() && home_trimmed != "/" {
            draft.title = draft.title.replace(home_trimmed, "<HOME>");
            draft.rendered_body = draft.rendered_body.replace(home_trimmed, "<HOME>");
            if let Some(scope) = &mut draft.crate_scope {
                *scope = scope.replace(home_trimmed, "<HOME>");
            }
            for label in &mut draft.labels {
                *label = label.replace(home_trimmed, "<HOME>");
            }
        }
        let matcher = LinearSecretMatcher::default();
        validate_report_draft(draft, &matcher).map_err(|e| match e {
            ReportPolicyError::TvKioskDenied => SurfaceError::TvKioskReadOnly,
            ReportPolicyError::SecretDetected { .. } => SurfaceError::SecretBlocked,
            other => SurfaceError::Platform(other.to_string()),
        })
    }

    /// Dispatches a read-only swarm slash command over IPC (blocks mutations on TV kiosk).
    pub fn dispatch_slash_command(
        &mut self,
        input: &str,
        expanded_alias: Option<(String, String)>,
    ) -> Result<Option<SlashDispatchEnvelope>, SurfaceError> {
        let Some(env) = parse_swarm_slash_command(input, expanded_alias)? else {
            return Ok(None);
        };
        if self.kiosk_tv
            && matches!(
                env.command,
                SwarmSlashCommand::Hyperplan
                    | SwarmSlashCommand::Brainstorm
                    | SwarmSlashCommand::Work
                    | SwarmSlashCommand::Loop
            )
            && !env.args.dry_run
        {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        Ok(Some(env))
    }

    /// Marks `MainStage` dirty, computes the frustum-culled Plan DAG frame, and flushes `PartViewHost` (`FF-129`).
    pub fn visible_plan_frame(&mut self) -> srx_kit::VisiblePlanFrame {
        self.parts.mark_dirty(PartRegion::MainStage);
        let frame =
            self.plan_board
                .cull_viewport(self.plan_viewport, true, &self.collapsed_plan_epics);
        let _ = self
            .parts
            .flush_dirty(&mut self.render_guard, &RenderBudget::default());
        frame
    }

    /// Opens an interactive `PlanProposalBatch` diff review inside `DesktopShell`.
    pub fn open_proposal_review(
        &mut self,
        batch: PlanProposalBatch,
        expanded_alias: Option<(String, String)>,
    ) {
        self.proposal_review = Some(PlanProposalReviewModel::new(batch, expanded_alias));
    }

    /// Discards any active `PlanProposalBatch` diff review.
    pub fn discard_proposal_review(&mut self) {
        self.proposal_review = None;
    }

    /// Renders one frame via the active [`SurfaceBackend`].
    pub fn render_frame(&mut self, frame_index: u64) -> Result<RgbaFrame, SurfaceError> {
        let theme = self.active_theme();
        self.backend
            .render_frame(frame_index, theme, self.layout.mode)
    }

    /// Returns the idle or active tick rate in Hz reported by the backend (`VER-SURF-28`).
    pub fn tick_hz(&self, active_streaming: bool) -> u32 {
        self.backend.tick_hz(active_streaming)
    }

    /// Resolves and applies a 3-axis theme request (`INV-SURF-02`).
    pub fn apply_resolved_theme(&mut self, input: ResolveInput<'_>) -> ResolvedTheme {
        let resolved = ThemeResolver::resolve(input);
        self.set_theme(resolved.selection.id, resolved.selection.cvd_safe);
        let fam = resolved
            .selection
            .id
            .family()
            .map_or("hc", |f| f.slug());
        let alias_target = resolved.alias_resolved_from.unwrap_or("none");
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "theme".to_owned(),
            detail: format!(
                "theme_slug={};theme_family={fam};schema_sha256={TOKENS_SCHEMA_SHA256};alias_target={alias_target}",
                resolved.selection.id.slug()
            ),
            pinned_startup: false,
        });
        resolved
    }

    /// Resolves and applies a unified 3-axis theme request (`INV-SURF-02`, all 62 themes).
    pub fn apply_resolved_theme_ref(
        &mut self,
        input: ResolveInput<'_>,
    ) -> srx_icons::community::ResolvedThemeRef {
        let resolved = srx_icons::community::resolve_ref(input);
        self.set_theme_ref(resolved.theme_ref, resolved.cvd_safe);
        let fam = resolved
            .family
            .map(|f| f.slug())
            .or(resolved.community_family)
            .unwrap_or("hc");
        let alias_target = resolved.alias_resolved_from.unwrap_or("none");
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "theme".to_owned(),
            detail: format!(
                "theme_slug={};theme_family={fam};schema_sha256={TOKENS_SCHEMA_SHA256};alias_target={alias_target}",
                resolved.theme_ref.slug()
            ),
            pinned_startup: false,
        });
        resolved
    }

    /// Returns whether CVD-safe palette tokens are currently active.
    pub const fn is_cvd_safe(&self) -> bool {
        self.cvd_safe
    }

    /// Returns the active unified theme reference (built-in or community).
    pub const fn theme_ref(&self) -> srx_icons::community::ThemeRef {
        self.theme_ref
    }

    /// Returns the materialized active palette (built-in or community).
    pub fn active_palette(&self) -> srx_icons::community::ThemePalette {
        srx_icons::community::palette_for(self.theme_ref, self.cvd_safe)
    }

    /// Updates the active theme identifier and CVD-safe mode.
    ///
    /// Marks all workbench parts dirty and queues a polite announcement only when the pair changes.
    pub fn set_theme(&mut self, theme_id: ThemeId, cvd_safe: bool) {
        self.set_theme_ref(srx_icons::community::ThemeRef::Builtin(theme_id), cvd_safe);
    }

    /// Updates the active unified theme reference (Trinity or Community OSS) and CVD-safe mode.
    pub fn set_theme_ref(&mut self, theme_ref: srx_icons::community::ThemeRef, cvd_safe: bool) {
        if self.theme_ref == theme_ref && self.cvd_safe == cvd_safe {
            return;
        }
        self.theme_ref = theme_ref;
        self.theme_id = match theme_ref {
            srx_icons::community::ThemeRef::Builtin(id) => id,
            srx_icons::community::ThemeRef::Community(_) => {
                if theme_ref.is_dark() {
                    ThemeId::SharbhDark
                } else {
                    ThemeId::SharbhLight
                }
            }
        };
        self.cvd_safe = cvd_safe;
        self.host_snapshot.high_contrast = theme_ref.is_high_contrast();
        self.host_snapshot.true_black_oled =
            theme_ref == srx_icons::community::ThemeRef::Builtin(ThemeId::ShunyaDark);
        self.parts.mark_all_dirty();
        let message = if cvd_safe {
            format!("Theme: {} (CVD)", theme_ref.slug())
        } else {
            format!("Theme: {}", theme_ref.slug())
        };
        let _ = self
            .a11y
            .announce_live_region(LiveRegionPoliteness::Polite, &message);
    }

    /// Switches the active theme family. Keeps dark or light polarity and CVD-safe mode.
    pub fn switch_theme_family(&mut self, family: ThemeFamily) -> ThemeId {
        let next = if self.theme_id.is_dark() {
            family.dark_theme()
        } else {
            family.light_theme()
        };
        self.set_theme(next, self.cvd_safe);
        next
    }

    /// Returns the active compiled theme specification from `srx-icons`.
    pub fn active_theme(&self) -> &'static ThemeSpec {
        spec_for(self.theme_id, self.cvd_safe)
    }

    /// Returns `true` when lazy `IdeFull` controller or subsystem state is allocated.
    pub fn is_ide_allocated(&self) -> bool {
        self.ide.is_some() || self.subsystems.is_some()
    }

    /// Releases lazy-boxed `IdeFull` controller and subsystem allocations back to `None`.
    pub fn release_ide_state(&mut self) {
        self.ide = None;
        self.subsystems = None;
    }

    /// Pins structured cold-boot and layout-migration telemetry in `SrxCapRing`.
    pub fn record_shell_boot_telemetry(
        &mut self,
        ttfp_ms: u64,
        interactive_ms: u64,
        layout_migration_outcome: &str,
    ) {
        self.telemetry
            .record_boot_telemetry(srx_kit::ShellBootTelemetry {
                ttfp_ms,
                interactive_ms,
                layout_migration_outcome: layout_migration_outcome.to_owned(),
            });
    }

    /// Records a bounded shell performance metric in `SrxCapRing` (bypasses `1/s` limiter).
    pub fn record_shell_perf(
        &mut self,
        metric: srx_kit::ShellPerfMetric,
        value: u64,
        timestamp_ms: u64,
    ) {
        self.telemetry.record_shell_perf(srx_kit::ShellPerfRecord {
            metric,
            value,
            timestamp_ms,
        });
    }

    /// Logs `pss_kib` and evicts closed-drawer lazy IDE caches above `IDLE_PSS_EVICT_THRESHOLD_KIB`.
    pub fn check_pss_and_evict_if_over_budget(
        &mut self,
        pss_kib: u64,
        drawer_open: bool,
        timestamp_ms: u64,
    ) -> bool {
        self.record_shell_perf(
            srx_kit::ShellPerfMetric::MemoryPssKib,
            pss_kib,
            timestamp_ms,
        );
        if !drawer_open && pss_kib > IDLE_PSS_EVICT_THRESHOLD_KIB {
            self.release_ide_state();
            return true;
        }
        false
    }

    /// Samples self PSS through `srx-sys` and enforces `IDLE_PSS_EVICT_THRESHOLD_KIB`.
    pub fn sample_and_enforce_pss_budget(
        &mut self,
        drawer_open: bool,
        timestamp_ms: u64,
    ) -> Option<(u64, bool)> {
        srx_sys::detect_self_pss_kib().map(|pss_kib| {
            (
                pss_kib,
                self.check_pss_and_evict_if_over_budget(pss_kib, drawer_open, timestamp_ms),
            )
        })
    }

    /// Records a cold-boot phase duration in `SrxCapRing`.
    pub fn record_boot_phase_ms(&mut self, phase: &str, elapsed_ms: u64) {
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "ui.boot.phase_ms".to_owned(),
            detail: format!("phase={phase} ms={elapsed_ms}"),
            pinned_startup: true,
        });
    }

    /// Records a pane or drawer switch duration in `SrxCapRing`.
    pub fn record_pane_switch_us(&mut self, from: &str, to: &str, elapsed_us: u64) {
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "ui.pane.switch_us".to_owned(),
            detail: format!("from={from} to={to} us={elapsed_us}"),
            pinned_startup: false,
        });
    }

    /// Records a [`crate::daemon::DaemonWorkerMetrics`] snapshot in `SrxCapRing`.
    pub fn record_ipc_metrics(&mut self, metrics: &crate::daemon::DaemonWorkerMetrics) {
        self.telemetry.record(UiTelemetryEvent {
            timestamp_sec: 0,
            category: "ui.ipc.metrics".to_owned(),
            detail: format!(
                "queue={} l0={} l1={} l2={} dropped={} done={} main_thread={}",
                metrics.queue_depth,
                metrics.lane0_depth,
                metrics.lane1_depth,
                metrics.lane2_depth,
                metrics.dropped_coalesced_total,
                metrics.completed_total,
                metrics.main_thread_calls_total
            ),
            pinned_startup: false,
        });
    }

    /// Returns an immutable reference to the pure-Rust IDE workbench controller (`FF-146`–`FF-151`).
    pub fn ide(&self) -> &crate::ide::IdeWorkbenchController {
        static EMPTY_IDE: std::sync::OnceLock<crate::ide::IdeWorkbenchController> =
            std::sync::OnceLock::new();
        self.ide
            .as_deref()
            .unwrap_or_else(|| EMPTY_IDE.get_or_init(crate::ide::IdeWorkbenchController::new))
    }

    /// Returns a mutable reference to the pure-Rust IDE workbench controller, allocating lazily.
    pub fn ide_mut(&mut self) -> &mut crate::ide::IdeWorkbenchController {
        self.ide
            .get_or_insert_with(|| Box::new(crate::ide::IdeWorkbenchController::new()))
            .as_mut()
    }

    /// Dispatches an [`crate::ide::IdeAction`] with kiosk-TV fail-closed guard and
    /// single-region [`PartViewHost`] dirtying (`VER-SURF-55`).
    pub fn dispatch_ide_action(
        &mut self,
        action: crate::ide::IdeAction,
    ) -> Result<PartFlushReport, SurfaceError> {
        if self.kiosk_tv && action.is_mutating() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let region = action.target_region();
        self.ide_mut().apply(action)?;
        self.parts.mark_dirty(region);
        self.render_guard.reset_counters();
        self.parts
            .flush_dirty(&mut self.render_guard, &RenderBudget::default())
    }

    /// Returns an immutable reference to Checkpoint `0G` IDE subsystem views.
    pub fn subsystems(&self) -> &crate::subsystems::IdeSubsystemsState {
        static EMPTY_SUBSYSTEMS: std::sync::OnceLock<crate::subsystems::IdeSubsystemsState> =
            std::sync::OnceLock::new();
        self.subsystems.as_deref().unwrap_or_else(|| {
            EMPTY_SUBSYSTEMS.get_or_init(crate::subsystems::IdeSubsystemsState::new)
        })
    }

    /// Returns a mutable reference to Checkpoint `0G` IDE subsystem views, allocating lazily.
    pub fn subsystems_mut(&mut self) -> &mut crate::subsystems::IdeSubsystemsState {
        self.subsystems
            .get_or_insert_with(|| Box::new(crate::subsystems::IdeSubsystemsState::new()))
            .as_mut()
    }

    /// Dispatches a [`crate::subsystems::SubsystemAction`] with kiosk-TV fail-closed guard
    /// and single-region [`PartViewHost`] dirtying (`VER-SURF-68`).
    pub fn dispatch_subsystem_action(
        &mut self,
        action: crate::subsystems::SubsystemAction,
    ) -> Result<PartFlushReport, SurfaceError> {
        if self.kiosk_tv && action.is_mutating() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let region = action.target_region();
        self.subsystems_mut().apply(action)?;
        self.parts.mark_dirty(region);
        self.render_guard.reset_counters();
        self.parts
            .flush_dirty(&mut self.render_guard, &RenderBudget::default())
    }

    /// Returns the active WebView count (always `0` in `v0.1.0`).
    pub const fn webview_count(&self) -> usize {
        0
    }

    /// Returns whether this shell is running in read-only TV kiosk mode.
    pub const fn is_kiosk_tv(&self) -> bool {
        self.kiosk_tv
    }

    /// Returns the single fail-closed workspace trust state (defaults to `false`).
    pub const fn workspace_trusted(&self) -> bool {
        self.workspace_trusted
    }

    /// Updates workspace trust and propagates it to `WorkspaceTrustUiState` if initialized.
    pub fn set_workspace_trusted(&mut self, trusted: bool) {
        self.workspace_trusted = trusted;
        if let Some(sub) = self.subsystems.as_mut() {
            let _ = sub.apply(crate::subsystems::SubsystemAction::WorkspaceSetTrusted(
                trusted,
            ));
        }
    }

    /// Returns the currently negotiated daemon wire protocol version.
    pub const fn daemon_proto(&self) -> ProtoVersion {
        self.daemon_proto
    }

    /// Executes a single deterministic smoke frame and reports diagnostics.
    pub fn smoke_summary(&mut self) -> Result<SmokeSummary, SurfaceError> {
        let frame = self.render_frame(0)?;
        Ok(SmokeSummary {
            backend: self.backend.name(),
            theme_slug: self.theme_id.slug(),
            mode: self.layout.mode,
            kiosk_tv: self.kiosk_tv,
            webview_count: self.webview_count(),
            width: frame.width,
            height: frame.height,
            tick_hz_idle: self.tick_hz(false),
            daemon_proto: self.daemon_proto,
        })
    }
}

/// Parses any canonical 22-theme slug, bare family slug, or legacy alias.
pub fn parse_theme_slug(slug: &str) -> Option<ThemeId> {
    ThemeResolver::parse_slug(slug).0
}

#[cfg(test)]
mod mesh_tests {
    use super::*;
    use crate::backend::HeadlessDesktopBackend;
    use srx_kit::{MeshBannerState, MeshPeerBadge, MeshUiIntent};
    use srx_proto::{EgressTier, HostRadioAdvisory, MeshTrustTier};

    #[test]
    fn desktop_shell_mesh_banner_airgap_override_and_kiosk_guard() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let active = MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![MeshPeerBadge {
                peer_short_id: "deadbeef".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("mesh".to_owned()),
            }],
        };
        shell.set_mesh_banner(active.clone());
        assert!(shell.posture_badges().iter().any(|b| b == "MESH:1P"));

        shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        assert!(!shell.mesh_banner.enabled);
        assert!(shell.mesh_banner.peers.is_empty());
        shell.set_mesh_banner(active);
        assert!(!shell.mesh_banner.enabled);
        assert!(
            shell
                .posture_badges()
                .iter()
                .all(|b| !b.starts_with("MESH:"))
        );

        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        let err =
            kiosk.dispatch_live_action(DesktopLiveAction::MeshIntent(MeshUiIntent::EnableMesh));
        assert!(matches!(err, Err(SurfaceError::TvKioskReadOnly)));
    }

    #[test]
    fn desktop_shell_blob_view_airgap_override_and_kiosk_guard() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let active = srx_kit::BlobSurfaceView::from_status(
            EgressTier::LanVpnMesh,
            &srx_proto::BlobStatusResponse {
                active: vec![
                    srx_proto::BlobSwarmSummary {
                        name: "weights".to_owned(),
                        root_digest: "abcdef0123456789abcdef0123456789".to_owned(),
                        mode: srx_proto::BlobWorkerMode::IrohPrivate,
                        state: srx_proto::BlobStageState::Staging,
                        bytes_done: 250,
                        total_bytes: 1000,
                        peers: 2,
                    },
                    srx_proto::BlobSwarmSummary {
                        name: "dataset".to_owned(),
                        root_digest: "0123456789abcdef0123456789abcdef".to_owned(),
                        mode: srx_proto::BlobWorkerMode::BtPublic,
                        state: srx_proto::BlobStageState::Seeding,
                        bytes_done: 500,
                        total_bytes: 500,
                        peers: 4,
                    },
                ],
            },
        );
        shell.set_blob_view(active.clone());
        assert!(shell.posture_badges().iter().any(|b| b == "BLOB:1D/1S"));

        shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        assert_eq!(shell.blob_view.active_count, 0);
        shell.set_blob_view(active);
        assert_eq!(shell.blob_view.active_count, 0);
        assert!(
            shell
                .posture_badges()
                .iter()
                .any(|b| b == srx_kit::AIRGAP_BADGE_LOCAL)
        );
        assert!(
            shell
                .posture_badges()
                .iter()
                .all(|b| !b.starts_with("BLOB:"))
        );

        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        let err = kiosk.dispatch_live_action(DesktopLiveAction::BlobStop("weights".to_owned()));
        assert!(matches!(err, Err(SurfaceError::TvKioskReadOnly)));
        let explain_err = kiosk.dispatch_live_action(DesktopLiveAction::BlobExplain(
            ".srx/blobs/model.toml".to_owned(),
        ));
        assert!(matches!(explain_err, Err(SurfaceError::TvKioskReadOnly)));
    }

    #[test]
    fn desktop_shell_identity_actions_enforce_kiosk_and_airgap_guards() {
        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        let hex = "aa".repeat(32);
        let add = DesktopLiveAction::IdDeviceAdd(srx_proto::IdDeviceAddReq {
            node_id_hex: hex.clone(),
            device_label: "tablet".to_owned(),
            surface_kind: srx_proto::SurfaceKind::Tablet,
            vault_mask: None,
        });
        let revoke = DesktopLiveAction::IdDeviceRevoke(srx_proto::IdDeviceRevokeReq {
            node_id_hex: hex.clone(),
            reason: None,
        });
        let link_tv = DesktopLiveAction::IdLinkTv(srx_proto::IdLinkTvReq {
            pairing_code: "123456".to_owned(),
            device_label: "living-room-tv".to_owned(),
            tv_node_id_hex: None,
        });
        let fed_bind = DesktopLiveAction::IdFederationBind(srx_proto::IdFederationBindReq {
            jwt: "jwt".to_owned(),
            jwks_json: "{}".to_owned(),
            expected_issuer: "https://idp.example.com".to_owned(),
            expected_audience: "sharbh".to_owned(),
            expected_did_web: None,
            actor_surface: Some(srx_proto::SurfaceKind::DesktopGui),
            source_trust_rank: 4,
        });
        let fed_revoke = DesktopLiveAction::IdFederationRevoke(srx_proto::IdFederationRevokeReq {
            attestation_id_hex: hex,
        });
        for action in [&add, &revoke, &link_tv, &fed_bind, &fed_revoke] {
            assert!(action.is_mutating());
            assert_eq!(action.ipc_lane(), crate::daemon::IpcLane::SafetyInput);
            assert!(matches!(
                kiosk.dispatch_live_action(action.clone()),
                Err(SurfaceError::TvKioskReadOnly)
            ));
        }

        let mut airgap = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        airgap.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        let err = airgap.dispatch_live_action(fed_bind);
        assert!(matches!(err, Err(SurfaceError::Platform(msg)) if msg.contains("AirgapLocal")));
    }

    #[test]
    fn desktop_shell_lazy_boxes_ide_and_subsystems_until_accessed() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        assert!(!shell.is_ide_allocated());
        // Read-only accessors return static empty defaults without allocating.
        let _ = shell.ide();
        let _ = shell.subsystems();
        assert!(!shell.is_ide_allocated());

        shell.record_boot_phase_ms("frame0", 42);
        shell.record_pane_switch_us("thread", "review", 1_250);
        shell.record_ipc_metrics(&crate::daemon::DaemonWorkerMetrics::default());

        let _ = shell.ide_mut();
        assert!(shell.is_ide_allocated());
        shell.release_ide_state();
        assert!(!shell.is_ide_allocated());
    }

    #[test]
    fn desktop_shell_identity_badge_and_tv_enrollment_guard() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        let id_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1234567890abcdef".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 4,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        let id_view =
            srx_kit::IdentityStatusView::from_status_resp(&id_status, Some(EgressTier::LanVpnMesh));
        shell.set_identity_view(id_view.clone());
        assert!(shell.posture_badges().iter().any(|b| b == "ID:4D"));

        shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        assert!(shell.identity_view.is_airgap_paused());
        assert!(shell.posture_badges().iter().any(|b| b == "ID:LOCAL-ONLY"));
        shell.set_identity_view(id_view);
        assert!(shell.identity_view.is_airgap_paused());

        let pq_status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1234567890abcdef".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: vec![srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::Secrets,
                current_epoch: 1,
                envelope_ver: 2,
            }],
        };
        let pq_view =
            srx_kit::IdentityStatusView::from_status_resp(&pq_status, Some(EgressTier::LanVpnMesh))
                .with_v040_details(
                    Some(&srx_proto::IdFederationListResp {
                        bindings: Vec::new(),
                    }),
                    Some(&srx_proto::IdProfileListResp {
                        profiles: vec![srx_proto::IdentityProfileSummary {
                            slug: "work".to_owned(),
                            active: true,
                            is_default: false,
                        }],
                    }),
                );
        shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        shell.set_identity_view(pq_view);
        assert!(shell.posture_badges().iter().any(|b| b == "ID:2D+PQ"));
        shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        assert!(shell.posture_badges().iter().any(|b| b == "ID:LOCAL-ONLY"));

        let enrollment =
            srx_kit::TvEnrollmentView::new("ABCD-1234", "srx:id:1234567890abcdef", 120);
        assert!(enrollment.is_ok());
        if let Ok(view) = enrollment {
            assert!(view.is_enrollment_not_step_up);
            shell.set_tv_enrollment(Some(view));
            assert!(shell.tv_enrollment.is_some());
        }
    }

    #[test]
    fn desktop_shell_identity_detail_lines_enforce_airgap_kiosk_and_scrubbing() {
        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1234567890abcdef".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 1,
            vault_epochs: vec![
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::AppearanceWallboard,
                    current_epoch: 1,
                    envelope_ver: 1,
                },
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::Secrets,
                    current_epoch: 4,
                    envelope_ver: 2,
                },
            ],
        };
        let devices = srx_proto::IdDeviceListResp {
            srx_id: Some("srx:id:1234567890abcdef".to_owned()),
            devices: vec![srx_proto::IdDeviceRecord {
                node_id_hex: "aabbccddeeff0011".to_owned(),
                device_label: "desktop-studio".to_owned(),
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
                subject: "SRX-RK1-SECRET".to_owned(),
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
        let detail = srx_kit::IdentityDetailView::from_responses(
            &status,
            Some(EgressTier::LanVpnMesh),
            Some(&devices),
            Some(&fed),
            Some(&profiles),
        );

        let mut shell = DesktopShell::new(
            Box::new(crate::backend::HeadlessDesktopBackend::default()),
            false,
            ThemeId::ShunyaDark,
        );
        shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        shell.set_identity_detail(detail.clone());
        let lines = shell.identity_detail_lines().join("\n");
        assert!(lines.contains("Status: ID:2D+PQ"));
        assert!(lines.contains("PQC X-Wing: Active (v2)"));
        assert!(lines.contains("desktop-studio"));
        assert!(lines.contains("https://idp.example.com"));
        assert!(lines.contains("work-eu (active)"));
        assert!(lines.contains("[REDACTED]"));
        assert!(!lines.contains("SRX-RK1-"));

        shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
        let airgap = shell.identity_detail_lines().join("\n");
        assert!(airgap.contains("Status: ID:LOCAL-ONLY"));
        assert!(airgap.contains("Sync Posture: Airgap Local-Only"));

        let mut tv = DesktopShell::new(
            Box::new(crate::backend::HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        tv.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
        tv.set_identity_detail(detail);
        let tv_lines = tv.identity_detail_lines().join("\n");
        assert!(tv_lines.contains("V0 Appearance & Wallboard"));
        assert!(tv_lines.contains("Kiosk mode: device, federation, and profile lists hidden."));
        assert!(!tv_lines.contains("desktop-studio"));
        assert!(!tv_lines.contains("idp.example.com"));
        assert!(!tv_lines.contains("work-eu"));
        assert!(!tv_lines.contains("Secrets"));

        // Legacy snapshot with active identity_view and inactive identity_detail stays synced.
        let active_status =
            srx_kit::IdentityStatusView::from_status_resp(&status, Some(EgressTier::LanVpnMesh));
        shell.apply_daemon_posture(
            Some(EgressTier::LanVpnMesh),
            srx_kit::ProximitySurfaceView::disabled(),
            srx_kit::MeshBannerState::disabled(),
            active_status.clone(),
            srx_kit::IdentityDetailView::inactive(),
            srx_kit::BlobSurfaceView::empty(EgressTier::LanVpnMesh),
        );
        let synced_lines = shell.identity_detail_lines().join("\n");
        assert!(synced_lines.contains("Status: ID:2D+PQ"));
        assert!(!synced_lines.contains("inactive"));

        shell.apply_daemon_posture(
            Some(EgressTier::AirgapLocal),
            srx_kit::ProximitySurfaceView::disabled(),
            srx_kit::MeshBannerState::disabled(),
            active_status.clone(),
            srx_kit::IdentityDetailView::inactive(),
            srx_kit::BlobSurfaceView::for_airgap_override(),
        );
        assert!(
            shell
                .identity_detail_lines()
                .join("\n")
                .contains("Status: ID:LOCAL-ONLY")
        );

        tv.apply_daemon_posture(
            Some(EgressTier::LanVpnMesh),
            srx_kit::ProximitySurfaceView::disabled(),
            srx_kit::MeshBannerState::disabled(),
            active_status,
            srx_kit::IdentityDetailView::inactive(),
            srx_kit::BlobSurfaceView::empty(EgressTier::LanVpnMesh),
        );
        assert!(
            tv.identity_detail_lines()
                .join("\n")
                .contains("Kiosk mode: device, federation, and profile lists hidden.")
        );
    }
}

#[cfg(test)]
mod sublime_shell_tests {
    use super::*;
    use crate::backend::HeadlessDesktopBackend;

    #[test]
    fn first_frame_boot_state_and_wait_handle_quit_confirmation() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        assert_eq!(
            shell.boot_state.active_font_profile,
            crate::fonts::DesktopFontProfile::SystemNative
        );
        assert!(!shell.boot_state.sidecar_fonts_verified);
        assert!(shell.boot_state.workspace_scan_deferred);
        assert!(shell.boot_state.daemon_attach_deferred);
        assert!(!shell.quit_requires_wait_confirmation());

        let handle = srx_proto::WaitHandleId([9u8; 16]);
        shell.register_wait_handle(handle);
        assert!(shell.quit_requires_wait_confirmation());
        assert!(shell.release_wait_handle(handle));
        assert!(!shell.quit_requires_wait_confirmation());
    }

    #[test]
    fn format_quota_pill_label_covers_provenance_drain_and_quarantine() {
        let base = |source: &str, kind: &str, rem: Option<u64>, q: u32, d: u32| {
            srx_proto::QuotaSummaryResp {
                quota_revision: 1,
                active_provider: Some("openai".to_owned()),
                active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
                quarantined_accounts: q,
                draining_accounts: d,
                windows: vec![srx_proto::QuotaWindowStatusDto {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work".to_owned(),
                    window_kind: kind.to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: source.to_owned(),
                    draining: d > 0,
                    limit_requests: Some(100),
                    remaining_requests: Some(50),
                    limit_tokens: Some(100_000),
                    remaining_tokens: rem,
                    reset_at_ns: None,
                    staleness_ms: 100,
                    updated_ns: 1,
                }],
            }
        };
        assert_eq!(
            DesktopShell::format_quota_pill_label(&base(
                "official_header",
                "rolling_5h",
                Some(42_000),
                0,
                0
            )),
            ("5h: 42k tok (Measured)".to_owned(), false)
        );
        assert_eq!(
            DesktopShell::format_quota_pill_label(&base(
                "local_ledger",
                "rolling_7d",
                Some(500),
                0,
                1
            )),
            ("7d: 500 tok (Estimated) · drain".to_owned(), true)
        );
        assert_eq!(
            DesktopShell::format_quota_pill_label(&base("reconciled", "rolling_30d", None, 2, 0)),
            ("30d: 50 req (Reconciled) · 2!".to_owned(), true)
        );
        let empty = srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: None,
            active_account_fp: None,
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: Vec::new(),
        };
        assert_eq!(
            DesktopShell::format_quota_pill_label(&empty),
            ("Quota: ready".to_owned(), false)
        );
    }

    #[test]
    fn font_profile_epoch_increments_on_profile_change() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        assert_eq!(shell.font_profile_epoch(), 0);
        // Same effective fallback (missing sidecar dirs) keeps epoch unchanged.
        let _ = shell.apply_font_profile("system-native", &[]);
        assert_eq!(shell.font_profile_epoch(), 0);
        // Switching to a custom profile with distinct mono family bumps epoch.
        let _ = shell.apply_font_profile("JetBrains Mono", &[]);
        let after_change = shell.font_profile_epoch();
        // Either sidecar unavailable keeps SystemNative fallback (epoch 0), or changes effective/mono (epoch >= 1).
        if shell.font_profile().effective != crate::fonts::DesktopFontProfile::SystemNative {
            assert_eq!(after_change, 1);
        } else {
            assert_eq!(after_change, 0);
        }
        // Directly verify real profile mutation increments epoch.
        shell.font_profile.mono_family = "SentinelMono";
        let _ = shell.apply_font_profile("system-native", &[]);
        assert_eq!(shell.font_profile_epoch(), after_change.wrapping_add(1));
    }

    #[test]
    fn apply_resolved_font_profile_and_live_snapshot_update_boot_state() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        assert!(!shell.boot_state.sidecar_fonts_verified);
        assert!(shell.boot_state.daemon_attach_deferred);

        let resolved = crate::fonts::ResolvedFontProfile {
            mono_family: "AsyncMono",
            ..crate::fonts::ResolvedFontProfile::default()
        };
        let _ = shell.apply_resolved_font_profile(resolved);
        assert!(shell.boot_state.sidecar_fonts_verified);
        assert_eq!(shell.font_profile_epoch(), 1);

        let snap = DesktopLiveState {
            connected: true,
            pending_approval_count: 3,
            ..DesktopLiveState::default()
        };
        let _ = shell.apply_live_state_snapshot(snap);
        assert!(!shell.boot_state.daemon_attach_deferred);
        assert!(shell.live_state().connected);
        assert_eq!(shell.daemon_snapshot.pending_approvals, 3);
    }

    #[test]
    fn pss_budget_evicts_closed_drawer_caches_and_exports_boot_telemetry() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        shell.record_shell_boot_telemetry(38, 112, "migrated_v1_to_v2");
        let _ = shell.ide_mut();
        assert!(shell.ide.is_some());

        assert!(!shell.check_pss_and_evict_if_over_budget(IDLE_PSS_EVICT_THRESHOLD_KIB, false, 10));
        assert!(shell.ide.is_some());

        assert!(!shell.check_pss_and_evict_if_over_budget(
            IDLE_PSS_EVICT_THRESHOLD_KIB + 1,
            true,
            20
        ));
        assert!(shell.ide.is_some());

        assert!(shell.check_pss_and_evict_if_over_budget(
            IDLE_PSS_EVICT_THRESHOLD_KIB + 1,
            false,
            30
        ));
        assert!(shell.ide.is_none());
        assert!(shell.subsystems.is_none());

        let lines = shell
            .telemetry
            .export_lines()
            .unwrap_or_else(|e| panic!("export: {e}"));
        assert!(lines.iter().any(|l| {
            l.starts_with(
                "[shell_boot] boot.ttfp_ms=38 boot.interactive_ms=112 layout_migration_outcome=migrated_v1_to_v2",
            )
        }));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("[shell_perf] memory.pss_kib="))
        );
    }

    #[test]
    fn ptc_trace_overlays_block_escape_on_desktop_and_stay_readonly_on_tv() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let trace = srx_proto::PtcExecutionTrace {
            exec_id: 42,
            script_sha256: srx_proto::ContentDigest([0x12; 32]),
            vm_ops_used: 90,
            host_calls_used: 1,
            peak_heap_bytes: 2_048,
            wall_ms: 8,
            taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
            taint_rank_out: srx_proto::TrustRank::ToolOutput,
            rule_id: None,
            redacted_hits: 0,
            completed_calls: vec![srx_proto::PtcCallSummary {
                index: 0,
                tool_name: "write_file".to_owned(),
                ok: true,
                byte_len: 64,
                trust_rank: srx_proto::TrustRank::ToolOutput,
            }],
            rolled_back_paths: vec!["src/old.rs".to_owned()],
            rollback_handle: Some(srx_proto::TurnRollbackHandle {
                exec_id: 42,
                session_id: srx_proto::SessionId([0x05; 16]),
                entries: vec![srx_proto::PtcPreimageEntry {
                    rel_path: "src/lib.rs".to_owned(),
                    pre_digest: Some(srx_proto::ContentDigest([0x01; 32])),
                    post_digest: Some(srx_proto::ContentDigest([0x02; 32])),
                }],
            }),
        };
        let suspended = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x33; 16],
                approval_nonce: [0x44; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("deploy".to_owned()),
                resource_path: "https://example.test".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm external deploy".to_owned(),
                expires_ns: 1_000_000,
            },
            log_utf8: Vec::new(),
            trace: trace.clone(),
        };

        let mut desktop =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        desktop.apply_ptc_run_rep(&suspended);
        assert!(
            desktop
                .overlays
                .contains(srx_kit::OverlayKind::ApprovalCard)
        );
        assert!(desktop.overlays.contains(srx_kit::OverlayKind::UndoToast));
        assert!(desktop.overlays.handle_escape().is_none());
        assert_eq!(
            desktop.ptc_diff_drawer_paths(),
            vec!["src/lib.rs".to_owned(), "src/old.rs".to_owned()]
        );
        desktop.dismiss_ptc_approval();
        assert!(
            !desktop
                .overlays
                .contains(srx_kit::OverlayKind::ApprovalCard)
        );
        assert!(desktop.overlays.handle_escape().is_none());
        desktop.dismiss_ptc_undo_toast();
        assert!(!desktop.overlays.contains(srx_kit::OverlayKind::UndoToast));

        let sid = srx_proto::SessionId([0x05; 16]);
        let mut interactive =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        interactive.apply_ptc_run_rep(&suspended);
        let resume = interactive.take_ptc_resume_request(sid, true);
        assert!(resume.is_some());
        assert!(interactive.take_ptc_resume_request(sid, true).is_none());
        let rollback = interactive.take_ptc_rollback_request();
        assert!(rollback.is_some());
        assert!(interactive.take_ptc_rollback_request().is_none());

        let mut tv = DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), true, theme_id);
        tv.apply_ptc_run_rep(&suspended);
        assert!(tv.take_ptc_resume_request(sid, true).is_none());
        assert!(tv.take_ptc_rollback_request().is_none());
        assert!(tv.build_ptc_read_span_request(sid, 0).is_none());
        assert!(!tv.overlays.contains(srx_kit::OverlayKind::ApprovalCard));
        assert!(!tv.overlays.contains(srx_kit::OverlayKind::UndoToast));
        assert!(tv.ptc_diff_drawer_paths().is_empty());
        let pill = match tv.ptc_status_pill() {
            Some(p) => p,
            None => panic!("expected TV status pill"),
        };
        assert!(pill.read_only_surface);
        assert_eq!(pill.badge_text, "PTC PAUSED · Read-only TV");
    }

    #[test]
    fn platform_accessibility_and_pressure_drop_telemetry_populate_diagnostics() {
        let theme_id = match ThemeId::from_slug("sharbh-dark") {
            Some(id) => id,
            None => panic!("expected sharbh-dark theme"),
        };
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        shell.host_snapshot.gpu_kind = srx_kit::GpuAdapterKind::Integrated;
        shell.host_snapshot.health.gpu = ProbeHealth::Live;
        shell.host_snapshot.health.memory = ProbeHealth::Live;
        shell.host_snapshot.supports_verified_backdrop_blur = true;
        let intent = shell.update_platform_accessibility(true, true, 100);
        assert!(!intent.blur_enabled);
        assert!(!shell.host_snapshot.supports_verified_backdrop_blur);
        assert_eq!(shell.host_snapshot.health.accessibility, ProbeHealth::Live);

        let first = UiPressurePush {
            seq: 5,
            pressure: srx_proto::PressureLevel::Nominal,
            psi_some_avg10_bps: 0,
            available_bytes: 16 * 1024 * 1024 * 1024,
            llm_active: false,
        };
        assert!(shell.apply_ui_pressure_push(first.clone(), 200).is_some());
        assert!(shell.apply_ui_pressure_push(first, 250).is_none());
        let diag = shell.morph_diagnostics_snapshot();
        assert!(diag.os_reduced_motion);
        assert!(diag.os_reduced_transparency);
        assert_eq!(diag.ui_pressure_dropped_total, 1);
    }

    #[test]
    fn apply_resolved_theme_records_theme_telemetry_event() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        let _ = shell.apply_resolved_theme(ResolveInput {
            user_global: Some("parchment"),
            ..ResolveInput::default()
        });
        let lines = shell
            .telemetry
            .export_lines()
            .unwrap_or_else(|e| panic!("export: {e}"));
        assert!(
            lines.iter().any(|l| {
                l.contains("] theme theme_slug=patra-light;theme_family=patra;schema_sha256=")
                    && l.contains(";alias_target=patra-light")
            }),
            "expected theme telemetry line, got: {lines:?}"
        );
    }
}

/// Idle PSS threshold (`160 MiB`) above which closed-drawer lazy caches are evicted.
pub const IDLE_PSS_EVICT_THRESHOLD_KIB: u64 = 160 * 1_024;
