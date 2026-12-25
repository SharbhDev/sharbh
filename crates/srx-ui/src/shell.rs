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
    ResolveInput, ResolvedTheme, Rgba8, ThemeFamily, ThemeId, ThemeResolver, ThemeSpec, spec_for,
};
use srx_kit::{
    A11yAdapter, AdaptiveFramePacer, BackdropMode, DEFAULT_REFRESH_MHZ, DefaultMcpAppHost,
    DefaultRenderGuard, DiffReviewController, EffectIntent, ExternalPressureEvent, FocusRegionRing,
    HeadlessDiffReview, HostCapabilitySnapshot, IntentEffect, KeybindingResolver, LayoutTree,
    LiveRegionPoliteness, MAX_SRXCAP_DIR_BYTES, McpAppHost, McpAppManifest, MorphPolicyEngine,
    MorphSliderState, MorphTransitionRecord, NormalizedTileGrid, OverlayDispatcher, PacingTier,
    PaneId, PaneKind, PartFlushReport, PartRegion, PartViewHost, PlanBoardModel,
    PlanProposalReviewModel, PowerSource, ProbeHealth, RenderBudget, RenderGuard,
    SlashDispatchEnvelope, SrxCapRing, SurfaceError, SwarmSlashCommand, ThermalLevel,
    ThrottledA11yAdapter, TierRange, TuiFallbackNode, UiIntent, UiStateStore, UiTelemetryEvent,
    UiTelemetrySink, WebGpuFailoverState, WorkspaceMode, parse_swarm_slash_command,
};
use srx_policy::{LinearSecretMatcher, ReportPolicyError, validate_report_draft};
use srx_proto::{
    FidelityProfile, PlanProposalApplyResponse, PlanProposalBatch, ProtoVersion, ReportDraft,
    ReportValidationResult, SurfaceKind, UiPressurePush,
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
    pub last_ui_pressure: Option<UiPressurePush>,
    last_effect_intent: EffectIntent,
    backend: Box<dyn SurfaceBackend>,
    parts: PartViewHost,
    focus_ring: FocusRegionRing,
    a11y: ThrottledA11yAdapter,
    theme_id: ThemeId,
    cvd_safe: bool,
    kiosk_tv: bool,
    font_profile: ResolvedFontProfile,
    daemon_proto: ProtoVersion,
    daemon_client: Option<DesktopDaemonClient>,
    live_state: DesktopLiveState,
    ide: crate::ide::IdeWorkbenchController,
    subsystems: crate::subsystems::IdeSubsystemsState,
    pub airgap_view: srx_kit::AirgapSurfaceView,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    pub mesh_banner: srx_kit::MeshBannerState,
    pub identity_view: srx_kit::IdentityStatusView,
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
            TierRange::new(FidelityProfile::Flat, FidelityProfile::Full)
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
        let mut morph_slider = MorphSliderState {
            active_profile: startup_profile,
            ..MorphSliderState::default()
        };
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
            last_ui_pressure: None,
            last_effect_intent,
            backend,
            parts,
            focus_ring,
            a11y,
            theme_id,
            cvd_safe: false,
            kiosk_tv,
            font_profile: ResolvedFontProfile::default(),
            daemon_proto: ProtoVersion::CURRENT,
            daemon_client: None,
            live_state: DesktopLiveState::default(),
            ide: crate::ide::IdeWorkbenchController::new(),
            subsystems: crate::subsystems::IdeSubsystemsState::new(),
            airgap_view: srx_kit::AirgapSurfaceView::default(),
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            identity_view: srx_kit::IdentityStatusView::inactive(),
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

    /// Registers a brokered `srx --wait` handle on this shell window (bounded at 256 handles).
    pub fn register_wait_handle(&mut self, handle: srx_proto::WaitHandleId) {
        const MAX_WAIT_HANDLES: usize = 256;
        if !self.active_wait_handles.contains(&handle)
            && self.active_wait_handles.len() < MAX_WAIT_HANDLES
        {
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

    /// Applies a live `UiPressurePush` from `srxd`, deduplicating replayed sequence numbers.
    pub fn apply_ui_pressure_push(
        &mut self,
        push: UiPressurePush,
        now_ms: u64,
    ) -> Option<EffectIntent> {
        if self
            .last_ui_pressure
            .as_ref()
            .is_some_and(|prev| prev.seq > 0 && push.seq <= prev.seq)
        {
            return None;
        }
        self.last_ui_pressure = Some(push);
        Some(self.evaluate_morph(now_ms))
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
            refresh_mhz.clamp(1_000, 1_000_000)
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
        let profile = match self.morph_engine.active_profile() {
            FidelityProfile::Terminal => "F0 Terminal",
            FidelityProfile::Embedded => "F1 Embedded",
            FidelityProfile::Flat => "F2 Flat",
            FidelityProfile::Balanced => "F3 Balanced",
            FidelityProfile::Full => "F4 Full",
        };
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
            let tier = match profile {
                FidelityProfile::Terminal => "F0",
                FidelityProfile::Embedded => "F1",
                FidelityProfile::Flat => "F2",
                FidelityProfile::Balanced => "F3",
                FidelityProfile::Full => "F4",
            };
            if self.morph_slider.auto {
                format!("FX: A-{tier}")
            } else {
                format!("FX: {tier}")
            }
        } else {
            let label = match profile {
                FidelityProfile::Terminal => "Terminal",
                FidelityProfile::Embedded => "Embedded",
                FidelityProfile::Flat => "Flat",
                FidelityProfile::Balanced => "Balanced",
                FidelityProfile::Full => "Full",
            };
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
        if self.last_swarm_event_seq > 0 && ev.seq <= self.last_swarm_event_seq {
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
    ) {
        self.set_airgap_posture(
            egress_tier.unwrap_or(srx_proto::EgressTier::AirgapLocal),
            srx_proto::HostRadioAdvisory::Partial,
        );
        self.set_proximity_view(proximity);
        self.set_mesh_banner(mesh_banner);
        self.set_identity_view(identity_view);
    }

    /// Pulls fresh live state from the attached `srxd` daemon.
    pub fn sync_daemon(&mut self) -> Result<&DesktopLiveState, SurfaceError> {
        let Some(client) = &self.daemon_client else {
            return Err(SurfaceError::Platform("daemon not attached".to_owned()));
        };
        let state = client.refresh()?;
        self.daemon_proto = state.daemon_proto;
        self.apply_daemon_posture(
            state.egress_tier,
            state.proximity_view.clone(),
            state.mesh_banner.clone(),
            state.identity_view.clone(),
        );
        self.daemon_snapshot = state.to_snapshot();
        self.live_state = state;
        Ok(&self.live_state)
    }

    /// Dispatches one ORCA-parity live daemon action with TV kiosk read-only enforcement.
    pub fn dispatch_live_action(
        &mut self,
        action: DesktopLiveAction,
    ) -> Result<DesktopLiveResult, SurfaceError> {
        if self.kiosk_tv && action.is_mutating() {
            return Err(SurfaceError::TvKioskReadOnly);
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
        self.theme_id
            .is_high_contrast()
            .then(|| self.active_theme().chrome().border_default)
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
        let repo_trimmed = repo_root.trim_end_matches(['/', '\\']);
        if !repo_trimmed.is_empty() && repo_trimmed != "/" && !repo_trimmed.ends_with(':') {
            draft.title = draft.title.replace(repo_trimmed, "<REPO>");
            draft.rendered_body = draft.rendered_body.replace(repo_trimmed, "<REPO>");
            if let Some(scope) = &mut draft.crate_scope {
                *scope = scope.replace(repo_trimmed, "<REPO>");
            }
            for label in &mut draft.labels {
                *label = label.replace(repo_trimmed, "<REPO>");
            }
        }
        let home_trimmed = home_dir.trim_end_matches(['/', '\\']);
        if !home_trimmed.is_empty() && home_trimmed != "/" && !home_trimmed.ends_with(':') {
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
        resolved
    }

    /// Returns whether CVD-safe palette tokens are currently active.
    pub const fn is_cvd_safe(&self) -> bool {
        self.cvd_safe
    }

    /// Updates the active theme identifier and CVD-safe mode.
    ///
    /// Marks all workbench parts dirty and queues a polite announcement only when the pair changes.
    pub fn set_theme(&mut self, theme_id: ThemeId, cvd_safe: bool) {
        if self.theme_id == theme_id && self.cvd_safe == cvd_safe {
            return;
        }
        self.theme_id = theme_id;
        self.cvd_safe = cvd_safe;
        self.host_snapshot.high_contrast = theme_id.is_high_contrast();
        self.host_snapshot.true_black_oled = theme_id == ThemeId::ShunyaDark;
        self.parts.mark_all_dirty();
        let message = if cvd_safe {
            format!("Theme: {} (CVD)", theme_id.slug())
        } else {
            format!("Theme: {}", theme_id.slug())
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

    /// Returns an immutable reference to the pure-Rust IDE workbench controller (`FF-146`–`FF-151`).
    pub fn ide(&self) -> &crate::ide::IdeWorkbenchController {
        &self.ide
    }

    /// Returns a mutable reference to the pure-Rust IDE workbench controller.
    pub fn ide_mut(&mut self) -> &mut crate::ide::IdeWorkbenchController {
        &mut self.ide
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
        self.ide.apply(action)?;
        self.parts.mark_dirty(region);
        self.render_guard.reset_counters();
        self.parts
            .flush_dirty(&mut self.render_guard, &RenderBudget::default())
    }

    /// Returns an immutable reference to Checkpoint `0G` IDE subsystem views.
    pub fn subsystems(&self) -> &crate::subsystems::IdeSubsystemsState {
        &self.subsystems
    }

    /// Returns a mutable reference to Checkpoint `0G` IDE subsystem views.
    pub fn subsystems_mut(&mut self) -> &mut crate::subsystems::IdeSubsystemsState {
        &mut self.subsystems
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
        self.subsystems.apply(action)?;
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

        let enrollment =
            srx_kit::TvEnrollmentView::new("ABCD-1234", "srx:id:1234567890abcdef", 120);
        assert!(enrollment.is_ok());
        if let Ok(view) = enrollment {
            assert!(view.is_enrollment_not_step_up);
            shell.set_tv_enrollment(Some(view));
            assert!(shell.tv_enrollment.is_some());
        }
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
}

#[cfg(test)]
mod shell_hardening_tests {
    use super::*;
    use crate::HeadlessDesktopBackend;

    #[test]
    fn pressure_and_swarm_dedup_reject_seq_zero_regression_and_clamp_refresh() {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        let p5 = UiPressurePush {
            seq: 5,
            pressure: srx_proto::PressureLevel::Nominal,
            psi_some_avg10_bps: 100,
            available_bytes: 1_000_000_000,
            llm_active: false,
        };
        assert!(shell.apply_ui_pressure_push(p5, 10).is_some());
        let p0 = UiPressurePush {
            seq: 0,
            pressure: srx_proto::PressureLevel::Nominal,
            psi_some_avg10_bps: 0,
            available_bytes: 1_000_000_000,
            llm_active: false,
        };
        assert!(shell.apply_ui_pressure_push(p0, 20).is_none());

        let _ = shell.update_display_refresh_mhz(200, 30);
        assert_eq!(shell.host_snapshot.display_refresh_mhz, 1_000);
        let _ = shell.update_display_refresh_mhz(5_000_000, 40);
        assert_eq!(shell.host_snapshot.display_refresh_mhz, 1_000_000);
    }
}
