//! Density, surface preferences, morph/backdrop/theme/CVD state, starter chips,
//! `srx-ref://` routing, TV kiosk D-pad/pacing, and daemon refresh methods for
//! [`SharbhDesktopView`] (`design/reliability.md` Phase 3 Slice 3).

use crate::daemon::DesktopDaemonClient;
use crate::fonts::DesktopFontProfile;
use crate::gpui_app::{InputTarget, MainStageOverlay, ReviewSubTab, SharbhDesktopView};
use srx_icons::theme::ThemeId;
use srx_kit::{
    DpadDir, PacingTier, PartFlushReport, PartRegion, RenderBudget, SurfaceError, UiIntent,
    WorkspaceMode,
};
use srx_proto::ChangeId;
use std::collections::BTreeSet;
use std::path::PathBuf;

impl SharbhDesktopView {
    /// Returns the effective [`srx_kit::density::DensityResolution`] (TV kiosk locked to `Comfortable`).
    #[must_use]
    pub fn effective_density(&self) -> srx_kit::density::DensityResolution {
        srx_kit::density::resolve_effective_density(
            self.ui_density,
            srx_kit::density::DensitySource::UserGlobal,
            self.shell.is_kiosk_tv(),
            None,
        )
    }

    /// Returns the effective [`srx_kit::density::DensityMetrics`] for layout spacing.
    #[must_use]
    pub fn effective_density_metrics(&self) -> srx_kit::density::DensityMetrics {
        self.effective_density().metrics
    }

    /// Classifies one dotted config key into its fail-closed [`srx_proto::ConfigSyncScope`].
    #[must_use]
    pub fn setting_sync_scope_for_key(&self, dotted_key: &str) -> srx_proto::ConfigSyncScope {
        srx_proto::classify_config_sync_scope(dotted_key)
    }

    /// Reports whether `dotted_key` can sync on the active surface (`TvKiosk` is read-only Vault 0).
    #[must_use]
    pub fn can_sync_config_key_on_current_surface(
        &self,
        dotted_key: &str,
        write_intent: bool,
    ) -> bool {
        let scope = self.setting_sync_scope_for_key(dotted_key);
        if !scope.allows_auto_sync() {
            return false;
        }
        if self.shell.is_kiosk_tv() {
            return !write_intent && scope.allows_tv_kiosk();
        }
        true
    }

    /// Updates [`srx_kit::density::UiDensity`], persists `[surface].density`, and marks layout dirty.
    pub fn set_ui_density(
        &mut self,
        density: srx_kit::density::UiDensity,
    ) -> Result<srx_kit::density::DensityResolution, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.ui_density = density;
        let resolved = srx_kit::density::resolve_effective_density(
            density,
            srx_kit::density::DensitySource::Interactive,
            false,
            None,
        );
        self.persist_surface_preferences();
        self.status_message = format!("Density: {}", resolved.effective.as_str());
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
        Ok(resolved)
    }

    /// Restores user-global `[surface]` density, backdrop mode, and morph profile on boot, locking TV kiosk to `Comfortable`.
    pub fn restore_surface_preferences(&mut self, cfg: srx_kit::UserSurfaceConfig) {
        let requested = cfg
            .density
            .unwrap_or(srx_kit::CANONICAL_SURFACE_DEFAULTS.density);
        let resolved = srx_kit::density::resolve_effective_density(
            requested,
            if cfg.density.is_some() {
                srx_kit::density::DensitySource::UserGlobal
            } else {
                srx_kit::density::DensitySource::Default
            },
            self.shell.is_kiosk_tv(),
            None,
        );
        self.ui_density = resolved.effective;
        if !self.shell.is_kiosk_tv() {
            if let Some(backdrop) = cfg.backdrop_mode {
                let _ = self.shell.set_backdrop_mode(backdrop, 0);
            }
            match cfg.profile {
                Some(srx_kit::SurfaceProfilePref::Fixed(p)) => {
                    let pct = cfg.level_pct.unwrap_or_else(|| p.default_level_pct());
                    let _ = self.shell.set_morph_slider(false, pct, Some(p), 0);
                }
                Some(srx_kit::SurfaceProfilePref::Auto) => {
                    let _ = self.shell.set_morph_slider(true, 100, None, 0);
                }
                None => {}
            }
            if let Some(posture) = cfg.chrome_posture {
                self.workbench_surface_cfg.chrome_posture = posture;
                self.minimal_shell.set_posture(posture);
            }
            if let Some(auto_hide) = cfg.tabs_auto_hide {
                self.workbench_surface_cfg.tabs_auto_hide = auto_hide;
                self.tab_strip.set_visibility(if auto_hide {
                    srx_kit::TabStripVisibility::AutoHide
                } else {
                    srx_kit::TabStripVisibility::Pinned
                });
            }
            if let Some(status_auto_hide) = cfg.status_bar_auto_hide {
                self.workbench_surface_cfg.status_bar_auto_hide = status_auto_hide;
            }
            if cfg.chrome_opacity_pct.is_some() {
                let _ = self.shell.set_chrome_opacity_pct(
                    cfg.chrome_opacity_pct,
                    self.shell.org_mdm_min_opacity_pct,
                    self.shell.safe_graphics,
                );
            }
        }
    }

    /// Computes active `Zone-0` pin reason flags that pierce `Canvas` unconditionally (`design/minimal.md`).
    #[must_use]
    pub fn active_zone0_pin_reasons(&self) -> u8 {
        let mut bits = 0u8;
        let live = self.shell.live_state();
        let pending = live
            .pending_approval_count
            .saturating_add(live.open_gate_count);
        if self.approval_capsule_open || pending > 0 {
            bits |= srx_kit::Zone0PinReason::SafetyCapsulePending.bit();
        }
        if self.active_input == crate::gpui_app::InputTarget::TerminalLive {
            bits |= srx_kit::Zone0PinReason::PtyRawLockActive.bit();
        }
        if self.chat_egress_tier != srx_proto::EgressTier::AirgapLocal {
            bits |= srx_kit::Zone0PinReason::CloudEgressActive.bit();
        }
        if self.last_chat_error.is_some() {
            bits |= srx_kit::Zone0PinReason::OfflineError.bit();
        }
        if live.open_gate_count > 0 || live.plugins_safe_mode {
            bits |= srx_kit::Zone0PinReason::PolicyOrTrustBlocked.bit();
        }
        let quota_degraded = live
            .quota_summary
            .as_ref()
            .is_some_and(|q| q.quarantined_accounts > 0 || q.draining_accounts > 0)
            || live.pool_status.as_ref().is_some_and(|p| {
                p.accounts
                    .iter()
                    .any(|a| a.draining || a.status == "cooldown")
            });
        if quota_degraded {
            bits |= srx_kit::Zone0PinReason::QuotaOrBreakerDegraded.bit();
        }
        bits
    }

    /// Resolves the effective pure-canvas chrome policy for this desktop view.
    #[must_use]
    pub fn resolved_chrome_policy(&self) -> srx_kit::ResolvedChromePolicy {
        let surface = if self.shell.is_kiosk_tv() {
            srx_kit::ChromePolicySurface::TvKiosk
        } else {
            srx_kit::ChromePolicySurface::Desktop
        };
        srx_kit::resolve_chrome_policy(srx_kit::ChromePolicyInput {
            surface,
            requested_posture: Some(self.workbench_surface_cfg.chrome_posture),
            from_repo_config: false,
            pin_reasons: self.active_zone0_pin_reasons(),
            auto_hc: self.shell.theme_ref().is_high_contrast(),
            reduced_motion: self.shell.host_snapshot.os_reduced_motion,
            accesskit_active: false,
            tabs_auto_hide: Some(self.workbench_surface_cfg.tabs_auto_hide),
            status_bar_auto_hide: Some(self.workbench_surface_cfg.status_bar_auto_hide),
        })
    }

    /// Updates the user-global `ChromePosture`, syncs chrome flags, and persists `config.toml`.
    pub fn set_chrome_posture(
        &mut self,
        posture: srx_kit::ChromePosture,
    ) -> Result<srx_kit::ChromePosture, srx_kit::SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(srx_kit::SurfaceError::TvKioskReadOnly);
        }
        let auto_hide = matches!(posture, srx_kit::ChromePosture::Canvas);
        self.workbench_surface_cfg.chrome_posture = posture;
        self.workbench_surface_cfg.tabs_auto_hide = auto_hide;
        self.workbench_surface_cfg.status_bar_auto_hide = auto_hide;
        self.minimal_shell.set_posture(posture);
        self.sync_tab_strip_guards();
        self.tab_strip.set_visibility(if auto_hide {
            srx_kit::TabStripVisibility::AutoHide
        } else {
            srx_kit::TabStripVisibility::Pinned
        });
        if auto_hide {
            self.status_bar_peek_open = false;
        }
        if let Some(path) = self.user_surface_config_path.as_deref() {
            let _ = crate::state::save_user_surface_config(path, &self.workbench_surface_cfg);
        }
        self.persist_surface_preferences();
        Ok(posture)
    }

    /// Toggles the zero-reflow ephemeral status bar peek overlay (`Alt+S`).
    pub fn toggle_status_bar_peek(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        self.canvas_hint_dismissed = true;
        self.status_bar_peek_open = !self.status_bar_peek_open;
    }

    /// Returns `true` when the dismissible turn-0 pure-canvas hint chip should float at bottom-right.
    #[must_use]
    pub fn should_show_canvas_turn0_hint(
        &self,
        policy: &srx_kit::ResolvedChromePolicy,
        raw_lock_active: bool,
    ) -> bool {
        !self.canvas_hint_dismissed
            && !self.shell.is_kiosk_tv()
            && !self.distraction_free
            && policy.mask.hide_status_bar
            && !self.status_bar_peek_open
            && !raw_lock_active
            && self.chat_timeline.block_count() == 0
            && self.minimal_shell.turn_count == 0
    }

    /// Permanently dismisses the turn-0 pure-canvas hint chip for this session.
    pub fn dismiss_canvas_turn0_hint(&mut self) {
        self.canvas_hint_dismissed = true;
    }

    /// Returns `(added_lines, removed_lines)` across all loaded review diff hunks.
    #[must_use]
    pub fn diff_line_counts(&self) -> (usize, usize) {
        let mut added = 0usize;
        let mut removed = 0usize;
        for hunk in &self.shell.diff_review.hunks {
            for line in hunk.text.lines() {
                if line.starts_with("+++") || line.starts_with("---") {
                    continue;
                }
                if line.starts_with('+') {
                    added = added.saturating_add(1);
                } else if line.starts_with('-') {
                    removed = removed.saturating_add(1);
                }
            }
        }
        (added, removed)
    }

    /// Returns `true` when the turn-0 self-disappearing starter chips should display.
    #[must_use]
    pub fn turn_zero_starter_chips_visible(&self) -> bool {
        self.oc.thread_cards.len() <= 1
            && self.oc.chat_messages.len() <= 1
            && self.chat_timeline.block_count() == 0
    }

    /// Handles clicks on the turn-0 starter chips near the centered composer.
    pub fn run_starter_chip_action(&mut self, action: &str) {
        match action {
            "files" => {
                self.sidebar_collapsed = false;
                self.persist_workbench_layout();
                self.status_message = "Opened file explorer.".to_owned();
            }
            "terminal" => {
                self.toggle_terminal_drawer_pill();
            }
            "diff" => {
                self.inspector_open = true;
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Diff));
                self.persist_workbench_layout();
                self.status_message = "Opened diff review.".to_owned();
            }
            "ide" => {
                self.set_workspace_mode(WorkspaceMode::IdeFull);
                self.active_stage_overlay = None;
                self.status_message = "Switched to IDE mode.".to_owned();
            }
            _ => {}
        }
    }

    /// Toggles the terminal drawer from the self-labeled `Term (N)` pill.
    pub fn toggle_terminal_drawer_pill(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks terminal spawn.".to_owned();
            return;
        }
        if self.terminal_drawer_open && self.active_stage_overlay.is_none() {
            self.terminal_drawer_open = false;
            self.terminal_maximized = false;
            self.workspace.splits.bottom_dock.open = false;
            self.persist_workbench_layout();
            self.status_message = "Closed terminal drawer.".to_owned();
            return;
        }
        let has_scoped_session = match self.selected_worktree.as_deref() {
            Some(wt_id) => self
                .shell
                .live_state()
                .sessions
                .iter()
                .any(|s| s.alive && s.worktree_id.as_deref() == Some(wt_id)),
            None => !self.shell.live_state().sessions.is_empty(),
        };
        if self.shell.live_state().connected && !has_scoped_session {
            let _ = self.spawn_shell_session();
        }
        self.terminal_drawer_open = true;
        self.terminal_maximized = false;
        self.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
        self.workspace.splits.bottom_dock.open = true;
        self.active_stage_overlay = None;
        if self.selected_session.is_some() {
            self.active_input = InputTarget::TerminalLive;
        }
        self.persist_workbench_layout();
    }

    /// Cycles through built-in desktop font profiles using only privacy-safe enum slugs.
    pub fn cycle_font_profile(&mut self, search_dirs: &[PathBuf]) -> DesktopFontProfile {
        let fp = self.shell.cycle_font_profile(search_dirs);
        self.status_message = match fp.fallback_reason {
            Some(reason) => format!(
                "Font: {} (fallback: {})",
                fp.effective.as_str(),
                reason.as_str()
            ),
            None => format!(
                "Font: {} ({} sidecars)",
                fp.effective.as_str(),
                fp.sidecar_fonts.len()
            ),
        };
        fp.effective
    }

    /// Opens a `MainStage` overlay (`> Board`, `> Roadmap`, `> Proposals`, `> Report`, `> Eval`).
    pub fn open_stage_overlay(&mut self, overlay: MainStageOverlay) {
        self.active_stage_overlay = Some(overlay);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
    }

    /// Closes any active `MainStage` overlay and returns to the primary workbench.
    pub fn close_stage_overlay(&mut self) {
        self.active_stage_overlay = None;
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
    }

    /// Parses and locally dispatches an internal `srx-ref://` jump URI.
    pub fn open_ref_uri(&mut self, raw: &str) -> Result<srx_kit::SrxRefUri, SurfaceError> {
        let uri =
            srx_kit::SrxRefUri::parse(raw).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        match &uri {
            srx_kit::SrxRefUri::Note { .. } => {
                self.close_stage_overlay();
                self.outliner
                    .open_note_ref(&uri)
                    .map_err(SurfaceError::Platform)?;
                self.refresh_outliner_live_context();
                self.status_message = format!("Opened note {}.", self.outliner.active_rel_path);
                self.mark_region_dirty(PartRegion::MainStage);
            }
            srx_kit::SrxRefUri::Tool { tool } => {
                self.open_tool(*tool)?;
            }
            srx_kit::SrxRefUri::File { rel_path, line, .. } => {
                self.close_stage_overlay();
                self.outliner.active = false;
                self.open_workspace_file(rel_path)?;
                if let Some(ln) = line
                    && let Some(doc) = self.workspace.active_doc.as_mut()
                {
                    let target = ln.saturating_sub(1) as usize;
                    doc.cursor_line = target.min(doc.line_count().saturating_sub(1));
                }
            }
            srx_kit::SrxRefUri::DiffHunk { .. } | srx_kit::SrxRefUri::DeltaOp { .. } => {
                self.open_tool(srx_kit::ToolId::Review)?;
            }
            srx_kit::SrxRefUri::Pty { session_id } => {
                self.select_session_and_focus(session_id.clone());
                self.open_tool(srx_kit::ToolId::Terminal)?;
            }
            srx_kit::SrxRefUri::ThreadTurn { turn, .. } => {
                self.close_stage_overlay();
                self.outliner.active = false;
                self.set_workspace_mode(WorkspaceMode::ThreadFirst);
                if let Some(t) = turn {
                    self.oc.selected_turn_id = Some(u64::from(*t));
                }
            }
        }
        Ok(uri)
    }

    /// Marks one workbench [`PartRegion`] dirty for the next `RenderGuard`-checked flush.
    pub fn mark_region_dirty(&mut self, region: PartRegion) {
        self.shell.mark_part_dirty(region);
    }

    /// Flushes visible dirty workbench regions through [`srx_kit::PartViewHost`] and `RenderGuard`.
    pub fn flush_render_parts(&mut self) -> Result<PartFlushReport, SurfaceError> {
        self.shell.begin_render_cycle();
        let report = self.shell.flush_dirty_parts(&RenderBudget::default())?;
        self.last_part_flush = report;
        Ok(report)
    }

    /// Marks the desktop window dormant (`0 Hz` pacing halt) or active.
    pub fn set_window_dormant(&mut self, dormant: bool) {
        self.window_dormant = dormant;
        if dormant {
            self.window_controls_hovered = false;
            self.caption_zone_hovered = false;
            self.top_hover_watcher_active = false;
        }
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Updates top-edge hover state for auto-hide window icons with `8 px` exit hysteresis.
    ///
    /// Enters reveal when `pointer_y <= 36.0` and exits when `pointer_y > 44.0`.
    /// Returns `true` only when hover state changed.
    pub fn update_window_controls_hover(&mut self, pointer_y: f32) -> bool {
        let next = if self.window_controls_hovered {
            pointer_y <= 44.0
        } else {
            pointer_y <= 36.0
        };
        if next != self.window_controls_hovered {
            self.window_controls_hovered = next;
            if !next {
                self.caption_zone_hovered = false;
            }
            true
        } else {
            false
        }
    }

    /// Returns `true` when auto-hide window controls and canvas anchor icons should show.
    #[must_use]
    pub fn window_controls_revealed(&self) -> bool {
        !self.shell.is_kiosk_tv()
            && (self.window_controls_hovered
                || self.caption_zone_hovered
                || self.tab_strip.revealed
                || self.win_chrome_fallback.high_contrast
                || self.shell.theme_ref().is_high_contrast()
                || self.workbench_surface_cfg.chrome_posture != srx_kit::ChromePosture::Canvas)
    }

    /// Returns the last visibility sent to `Window::set_native_titlebar_visibility`.
    #[must_use]
    pub const fn last_native_titlebar_visible(&self) -> Option<bool> {
        self.last_native_titlebar_visible
    }

    /// Auto-dismiss TTL for the out-of-flow transient status toast (`3 s`).
    pub const STATUS_TOAST_TTL_MS: u64 = 3_000;

    /// Synchronizes transient toast timestamps when `status_message` changes.
    pub fn sync_status_toast(&mut self, now_ms: u64) {
        if self.status_message != self.status_toast_last_seen {
            self.status_toast_last_seen = self.status_message.clone();
            if self.status_message.trim().is_empty() {
                self.status_toast_shown_at_ms = None;
                self.status_toast_dismissed = false;
            } else {
                self.status_toast_shown_at_ms = Some(now_ms);
                self.status_toast_dismissed = false;
            }
        }
    }

    /// Dismisses the active transient status toast if one is visible.
    pub fn dismiss_status_toast(&mut self) -> bool {
        if self.status_toast_shown_at_ms.is_some() && !self.status_toast_dismissed {
            self.status_toast_dismissed = true;
            self.status_toast_shown_at_ms = None;
            true
        } else {
            false
        }
    }

    /// Returns the active transient status toast message when status bar is hidden.
    #[must_use]
    pub fn active_status_toast(&self, now_ms: u64, status_bar_hidden: bool) -> Option<&str> {
        if !status_bar_hidden
            || self.shell.is_kiosk_tv()
            || self.status_toast_dismissed
            || self.approval_capsule_open
            || self.palette_open
        {
            return None;
        }
        let shown_at = self.status_toast_shown_at_ms?;
        if now_ms.saturating_sub(shown_at) >= Self::STATUS_TOAST_TTL_MS {
            return None;
        }
        let trimmed = self.status_message.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    /// Focuses a tile on the read-only TV kiosk wallboard grid (`INV-SURF-10`).
    pub fn focus_tv_tile(&mut self, tile_id: u64) -> bool {
        if self.shell.tv_grid.tiles.iter().any(|t| t.id == tile_id) {
            self.shell.tv_focus = Some(tile_id);
            self.mark_region_dirty(PartRegion::StatusBar);
            true
        } else {
            false
        }
    }

    /// Navigates the read-only TV kiosk wallboard focus one cardinal D-pad step.
    pub fn navigate_tv_dpad(&mut self, dir: DpadDir) -> Option<u64> {
        let _ = self.shell.dispatch_intent(UiIntent::TvNavigate(dir));
        self.mark_region_dirty(PartRegion::StatusBar);
        self.shell.tv_focus
    }

    /// Resolves the active 4-tier [`PacingTier`] (`Dormant0Hz`, `TvWallboard2Hz`, `BackgroundStream15Hz`, `InteractiveNative`).
    pub fn active_pacing_tier(&self) -> PacingTier {
        let dormant =
            self.window_dormant || !self.streaming_enabled || !self.shell.live_state().connected;
        let terminal_visible = self.terminal_drawer_open;
        let interactive =
            !self.shell.is_kiosk_tv() && terminal_visible && self.selected_session.is_some();
        let background_stream = self.streaming_enabled
            && self.shell.live_state().connected
            && (self.shell.is_kiosk_tv()
                || (terminal_visible && !self.shell.live_state().sessions.is_empty()));
        self.shell.pacing_tier_native(
            dormant,
            interactive,
            background_stream,
            self.shell.host_snapshot.display_refresh_mhz,
        )
    }

    pub(crate) fn morph_now_ms(&self) -> u64 {
        self.morph_clock_start
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    /// Applies live `UiPressurePush` events and computes any cooperative Phase-B yield ack.
    pub fn apply_live_pressure_events(
        &mut self,
        events: &[srx_proto::UiPressurePush],
    ) -> (usize, Option<srx_proto::UiEffectsYieldAck>) {
        let now_ms = self.morph_now_ms();
        let mut applied = 0usize;
        let mut yield_ack = None;
        for ev in events {
            if self
                .shell
                .apply_ui_pressure_push(ev.clone(), now_ms)
                .is_some()
            {
                applied = applied.saturating_add(1);
                let critical = ev.pressure == srx_proto::PressureLevel::Critical;
                let elevated_llm =
                    ev.llm_active && ev.pressure == srx_proto::PressureLevel::Elevated;
                if critical || elevated_llm {
                    let req = srx_proto::UiEffectsYieldRequest {
                        seq: ev.seq,
                        reclaim_offscreen_targets: critical,
                        reason: if ev.llm_active {
                            "llm_pressure".to_owned()
                        } else {
                            "memory_pressure".to_owned()
                        },
                    };
                    yield_ack = Some(self.shell.handle_ui_effects_yield(&req, now_ms));
                }
            }
        }
        if applied > 0 {
            self.mark_region_dirty(PartRegion::StatusBar);
        }
        (applied, yield_ack)
    }

    /// Sets the user-global `config.toml` path used to persist manual morph preferences.
    pub fn set_surface_config_path(&mut self, path: Option<PathBuf>) {
        self.surface_config_path = path;
    }

    fn persist_surface_preferences(&self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(path) = self.surface_config_path.as_deref() else {
            return;
        };
        let profile = if self.shell.morph_slider.auto {
            srx_kit::SurfaceProfilePref::Auto
        } else {
            self.shell.morph_slider.preferred_profile.map_or(
                srx_kit::SurfaceProfilePref::Auto,
                srx_kit::SurfaceProfilePref::Fixed,
            )
        };
        let cfg = srx_kit::UserSurfaceConfig {
            profile: Some(profile),
            level_pct: Some(self.shell.morph_slider.level_pct),
            backdrop_mode: Some(self.shell.host_snapshot.backdrop_mode),
            density: Some(self.ui_density),
            chrome_posture: Some(self.workbench_surface_cfg.chrome_posture),
            tabs_auto_hide: Some(self.workbench_surface_cfg.tabs_auto_hide),
            status_bar_auto_hide: Some(self.workbench_surface_cfg.status_bar_auto_hide),
            send_on_enter: Some(self.workbench_surface_cfg.send_on_enter),
            gestures_enabled: Some(self.workbench_surface_cfg.gestures_enabled),
            chrome_opacity_pct: self.shell.chrome_opacity_requested_pct,
        };
        let _ = srx_kit::write_user_surface_config(path, cfg);
    }

    /// Updates Zone 2 (`Chrome`) opacity (`0..=100` integer), persists `[surface]`, and marks chrome dirty.
    pub fn apply_chrome_opacity_change(&mut self, requested: Option<u8>) {
        let (_effective, _reason, reopen_required) = self.shell.set_chrome_opacity_pct(
            requested,
            self.shell.org_mdm_min_opacity_pct,
            self.shell.safe_graphics,
        );
        self.status_message = if reopen_required {
            "Chrome opacity updated. Reopen window to apply backdrop.".to_owned()
        } else {
            format!(
                "Chrome opacity: {}%",
                self.shell.chrome_opacity_effective_pct
            )
        };
        self.persist_surface_preferences();
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Captures live `srxd` session IDs and surface state for in-process window replacement.
    #[must_use]
    pub fn window_reopen_session_snapshot(&self) -> crate::gpui::window::WindowReopenSnapshot {
        crate::gpui::window::WindowReopenSnapshot {
            state_dir: self.shell.daemon_state_dir(),
            workspace_root: self.workspace.root.clone(),
            selected_worktree: self.selected_worktree.clone(),
            selected_run: self.selected_run.clone(),
            selected_session: self.selected_session.clone(),
            session_cursors: self.session_cursors.clone(),
            kiosk_tv: self.shell.is_kiosk_tv(),
            theme_id: self.shell.theme_id(),
            cvd_safe: self.shell.is_cvd_safe(),
            theme_polarity_pinned: self.theme_polarity_pinned,
            backdrop_mode: self.shell.host_snapshot.backdrop_mode,
            requested_profile: self.shell.morph_slider.preferred_profile,
            requested_level_pct: Some(self.shell.morph_slider.level_pct),
            chrome_opacity_requested_pct: self.shell.chrome_opacity_requested_pct,
            org_mdm_min_opacity_pct: self.shell.org_mdm_min_opacity_pct,
            safe_graphics: self.shell.safe_graphics,
        }
    }

    /// Applies a Morph Level Slider update, updates status text, and persists `[surface]`.
    pub fn apply_morph_slider_change(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<srx_proto::FidelityProfile>,
    ) {
        let now_ms = self.morph_now_ms();
        let res = self
            .shell
            .set_morph_slider(auto, level_pct, preferred_profile, now_ms)
            .map(|_| ());
        let ok = res.is_ok();
        self.apply_action_status(res);
        self.status_message = self.shell.morph_status_chip(false);
        if ok {
            self.persist_surface_preferences();
        }
    }

    /// Applies a `BackdropMode` update, updates status text, and persists `[surface]`.
    pub fn apply_backdrop_mode_change(&mut self, mode: srx_kit::BackdropMode) {
        let now_ms = self.morph_now_ms();
        let res = self.shell.set_backdrop_mode(mode, now_ms).map(|_| ());
        let ok = res.is_ok();
        self.apply_action_status(res);
        self.status_message = self.shell.morph_status_chip(false);
        if ok {
            self.persist_surface_preferences();
        }
    }

    /// Toggles Phase-B `F5 Optical` quarter-res modal blur and updates the status chip.
    pub fn toggle_phase_b_optical(&mut self) {
        let now_ms = self.morph_now_ms();
        let next = !self.shell.phase_b_optical_enabled;
        let _ = self.shell.set_phase_b_optical_enabled(next, now_ms);
        self.status_message = self.shell.morph_status_chip(false);
    }

    /// Purges transient optical blur scratch targets when the window enters `Dormant0Hz`.
    pub fn enter_dormant_0hz(&mut self) -> u64 {
        let now_ms = self.morph_now_ms();
        self.shell.enter_dormant_0hz(now_ms)
    }

    /// Returns a pure-data snapshot of morph fidelity, clamping, probes, and dropped frames.
    pub fn morph_diagnostics_snapshot(&self) -> srx_kit::MorphDiagnosticsSnapshot {
        self.shell.morph_diagnostics_snapshot()
    }

    /// Cycles to the next compiled `srx-icons` schema v2 theme while preserving CVD-safe mode.
    pub fn cycle_theme(&mut self) -> ThemeId {
        let next_idx = (self.shell.theme_id().index() + 1) % ThemeId::ALL.len();
        let next = ThemeId::ALL[next_idx];
        let cvd = self.shell.is_cvd_safe();
        self.shell.set_theme(next, cvd);
        self.status_message = if cvd {
            format!("Theme: {} (CVD)", next.slug())
        } else {
            format!("Theme: {}", next.slug())
        };
        next
    }

    /// Toggles the CVD-safe semantic palette variant for the active theme.
    pub fn toggle_cvd_safe(&mut self) -> bool {
        let next_cvd = !self.shell.is_cvd_safe();
        self.shell.set_theme_ref(self.shell.theme_ref(), next_cvd);
        self.status_message = if next_cvd {
            "Palette: CVD-safe enabled.".to_owned()
        } else {
            "Palette: Standard.".to_owned()
        };
        next_cvd
    }

    /// Toggles the workspace layout between `ThreadFirst` and `IdeFull`.
    pub fn toggle_workspace_mode(&mut self) -> WorkspaceMode {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks layout changes.".to_owned();
            return self.shell.layout.mode;
        }
        let next = self.shell.morph_workspace();
        self.status_message = match next {
            WorkspaceMode::ThreadFirst => "Layout: Thread".to_owned(),
            WorkspaceMode::IdeFull => "Layout: IDE".to_owned(),
        };
        next
    }

    /// Sets the target [`WorkspaceMode`] without destroying open tabs, PTYs, or selections.
    pub fn set_workspace_mode(&mut self, mode: WorkspaceMode) -> WorkspaceMode {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks layout changes.".to_owned();
            return self.shell.layout.mode;
        }
        self.active_stage_overlay = None;
        if self.shell.layout.mode != mode {
            let _ = self.shell.morph_workspace();
        }
        self.status_message = match self.shell.layout.mode {
            WorkspaceMode::ThreadFirst => "Layout: Thread".to_owned(),
            WorkspaceMode::IdeFull => "Layout: IDE".to_owned(),
        };
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.shell.layout.mode
    }

    /// Forks the active thread at `turn_id`, optionally creating a new linked worktree.
    pub fn fork_thread_at_card(
        &mut self,
        turn_id: u64,
        create_worktree: bool,
    ) -> Result<crate::antigravity::ThreadForkRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (target_wt_id, target_label) = if create_worktree && self.shell.live_state().connected {
            let created = self.create_quick_worktree().is_ok();
            let id = self.selected_worktree.clone();
            let label = if created {
                id.as_deref()
                    .and_then(|wid| {
                        self.shell
                            .live_state()
                            .worktrees
                            .iter()
                            .find(|w| w.id == wid)
                            .map(|w| w.slug.clone())
                    })
                    .unwrap_or_else(|| "new worktree".to_owned())
            } else {
                id.as_deref().unwrap_or("active worktree").to_owned()
            };
            (id, label)
        } else {
            let id = self.selected_worktree.clone();
            let label = id.as_deref().unwrap_or("local branch").to_owned();
            (id, label)
        };
        let record = self
            .oc
            .fork_thread_at(turn_id, target_wt_id, target_label.clone())
            .ok_or_else(|| SurfaceError::Platform(format!("turn {turn_id} not found")))?;
        self.status_message = format!("Forked thread at Turn {turn_id} -> {target_label}.");
        Ok(record)
    }

    /// Navigates from a diff hunk's [`ChangeId`] back to its originating `ThreadCard` turn.
    pub fn jump_to_change_provenance(&mut self, change_id: ChangeId) -> Option<u64> {
        let (turn_id, prompt_title) = {
            let prov = self.oc.provenance_for(&change_id)?;
            (prov.turn_id, prov.prompt_title.clone())
        };
        self.oc.selected_turn_id = Some(turn_id);
        self.active_stage_overlay = None;
        if !self.shell.is_kiosk_tv() {
            self.set_workspace_mode(WorkspaceMode::ThreadFirst);
        }
        self.status_message = format!("Provenance: Turn {turn_id} · {prompt_title}");
        Some(turn_id)
    }

    /// Pulls fresh state from `srxd` and updates the status footer.
    pub fn refresh_daemon(&mut self) {
        let mut should_refresh_roam = false;
        match self.shell.sync_daemon() {
            Ok(state) => {
                if let Some(id) = &self.selected_worktree
                    && !state.worktrees.iter().any(|w| &w.id == id)
                {
                    self.selected_worktree = None;
                }
                if self.selected_worktree.is_none() {
                    self.selected_worktree = state.worktrees.first().map(|w| w.id.clone());
                }
                if let Some(id) = &self.selected_run
                    && !state.runs.iter().any(|r| &r.id == id)
                {
                    self.selected_run = None;
                }
                if self.selected_run.is_none() {
                    self.selected_run = state.runs.first().map(|r| r.id.clone());
                }
                if state.connected {
                    let live_ids: BTreeSet<String> = state
                        .sessions
                        .iter()
                        .map(|s| s.session_id.clone())
                        .collect();
                    if self
                        .selected_session
                        .as_ref()
                        .is_some_and(|id| !live_ids.contains(id))
                    {
                        self.selected_session = None;
                        self.term_selection = None;
                    }
                    self.terminal_emulators
                        .retain(|id, _| live_ids.contains(id));
                    self.session_cursors.retain(|id, _| live_ids.contains(id));
                    self.session_cursor_trackers
                        .retain(|id, _| live_ids.contains(id));
                    self.last_term_dims.retain(|id, _| live_ids.contains(id));
                    should_refresh_roam = true;
                }
                if self.selected_session.is_none() {
                    self.selected_session = state.sessions.first().map(|s| s.session_id.clone());
                }
                self.oc.threads = state.threads.clone();
                self.oc.thread_checkpoints = state.thread_checkpoints.clone();
                self.oc.thread_queue = state.thread_queue.clone();
                if let Some(id) = &self.oc.active_thread_id
                    && !self.oc.threads.iter().any(|t| &t.id == id)
                {
                    self.oc.active_thread_id = None;
                }
                if self.oc.active_thread_id.is_none() {
                    self.oc.active_thread_id = self.oc.threads.first().map(|t| t.id.clone());
                }
                self.status_message = match (state.pending_approval_count, state.open_gate_count) {
                    (0, 0) => format!(
                        "Synced · {} worktrees · {} sessions",
                        state.worktrees.len(),
                        state.sessions.len(),
                    ),
                    (a, 0) => format!(
                        "Synced · {} worktrees · {} sessions · {a} approvals",
                        state.worktrees.len(),
                        state.sessions.len(),
                    ),
                    (0, g) => format!(
                        "Synced · {} worktrees · {} sessions · {g} gates",
                        state.worktrees.len(),
                        state.sessions.len(),
                    ),
                    (a, g) => format!(
                        "Synced · {} worktrees · {} sessions · {a} approvals · {g} gates",
                        state.worktrees.len(),
                        state.sessions.len(),
                    ),
                };
                self.observe_quota_rotation();
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let _ = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(sd);
                        let sessions = client.list_chat_sessions().ok();
                        let pins = client
                            .sync_pins(&srx_proto::PinSyncReq::default())
                            .ok()
                            .map(|p| p.pinned_ids);
                        let comments = client.list_diff_comments(None).ok();
                        let machines = client.list_machines().ok();
                        Box::new(move |view| {
                            if let Some(s) = sessions {
                                view.oc.sessions = s;
                                view.persist_session_headers_best_effort();
                            }
                            if let Some(p) = pins {
                                view.oc.pinned_ids = p;
                            }
                            if let Some(c) = comments {
                                view.oc.diff_comments = c;
                                view.sync_resolved_comments_from_records();
                            }
                            if let Some(m) = machines {
                                view.oc.machines = m;
                            }
                        })
                    });
                }
                if self.active_drawer_tool == srx_kit::ToolId::Plugins {
                    self.sync_marketplace_async();
                }
            }
            Err(err) => {
                self.status_message = format!("Sync failed: {err}");
            }
        }
        if should_refresh_roam {
            self.refresh_roam_from_daemon();
        }
    }

    /// Pulls fresh state from `srxd` while preserving a caller-supplied confirmation message.
    pub(crate) fn refresh_daemon_with_status(&mut self, msg: impl Into<String>) {
        self.refresh_daemon();
        self.status_message = msg.into();
    }

    pub(crate) fn sync_resolved_comments_from_records(&mut self) {
        self.oc.resolved_comment_ids = self
            .oc
            .diff_comments
            .iter()
            .filter(|c| c.resolved)
            .map(|c| c.annotation_id.clone())
            .collect();
    }
}
