//! Native GPUI window bootstrap, backdrop policy, and platform probes (`design/reliability.md` Phase 3).

use crate::gpui_app::SharbhDesktopView;
use crate::shell::DesktopShell;
use gpui::{Context, PowerMode, ThermalState, Window, WindowBackgroundAppearance};
use srx_icons::theme::ThemeId;
#[cfg(feature = "gpui-native")]
use {
    crate::daemon::DesktopLiveAction,
    crate::fonts::{
        default_sidecar_font_dirs, load_verified_sidecar_font_bytes, resolve_desktop_font_profile,
    },
    gpui::{
        App, AppContext, AsyncApp, Bounds, SharedString, TitlebarOptions, WeakEntity, WindowBounds,
        WindowOptions, point, px, size,
    },
    srx_kit::PartRegion,
    std::borrow::Cow,
    std::path::PathBuf,
};

/// Returns the active native GPUI backend label for the current target OS.
pub const fn native_backend_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "gpui-metal"
    } else if cfg!(target_os = "windows") {
        "gpui-d3d11"
    } else {
        "gpui-vulkan"
    }
}

/// Resolves the creation-latched [`WindowBackgroundAppearance`] from [`srx_kit::BackdropMode`].
///
/// Never toggled mid-session to preserve Direct-to-Display fast paths (`ADR-0021`).
pub fn resolve_native_window_background(
    backdrop_mode: srx_kit::BackdropMode,
    refresh_mhz: u32,
    requested_profile: Option<srx_proto::FidelityProfile>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    supports_verified_backdrop_blur: bool,
) -> WindowBackgroundAppearance {
    if kiosk_tv || theme_id.is_high_contrast() || theme_id == ThemeId::ShunyaDark {
        return WindowBackgroundAppearance::Opaque;
    }
    let profile = requested_profile.unwrap_or(srx_proto::FidelityProfile::Layered);
    if srx_kit::resolve_backdrop_vibrancy(
        backdrop_mode,
        refresh_mhz,
        None,
        profile,
        supports_verified_backdrop_blur,
    ) {
        #[cfg(target_os = "windows")]
        {
            WindowBackgroundAppearance::MicaBackdrop
        }
        #[cfg(not(target_os = "windows"))]
        {
            WindowBackgroundAppearance::Blurred
        }
    } else {
        WindowBackgroundAppearance::Opaque
    }
}

/// Maps a GPUI [`gpui::WindowAppearance`] value to `prefers_dark`.
#[must_use]
pub const fn window_appearance_prefers_dark(appearance: gpui::WindowAppearance) -> bool {
    matches!(
        appearance,
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
    )
}

fn map_gpui_thermal(state: ThermalState) -> srx_kit::ThermalLevel {
    match state {
        ThermalState::Nominal => srx_kit::ThermalLevel::Nominal,
        ThermalState::Fair => srx_kit::ThermalLevel::Fair,
        ThermalState::Serious => srx_kit::ThermalLevel::Serious,
        ThermalState::Critical => srx_kit::ThermalLevel::Critical,
    }
}

impl SharbhDesktopView {
    /// Attaches live GPUI 0.3 display-refresh, thermal, low-power, activation, and visibility observers.
    pub fn attach_native_platform_probes(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let now_ms = self.morph_now_ms();
        self.shell.refresh_host_probes(now_ms);
        if let Some(interval) = window.refresh_interval(cx) {
            self.shell.update_display_refresh_mhz(
                DesktopShell::refresh_mhz_from_interval(interval),
                now_ms,
            );
        }
        self.shell
            .update_platform_thermal_state(map_gpui_thermal(cx.thermal_state()), now_ms);
        if cx.power_mode() == PowerMode::LowPower {
            self.shell.update_platform_low_power(true, now_ms);
        }
        let weak_display = cx.entity().downgrade();
        let display_sub = window.observe_window_display(move |window, cx| {
            let Some(interval) = window.refresh_interval(cx) else {
                return;
            };
            let mhz = DesktopShell::refresh_mhz_from_interval(interval);
            let _ = weak_display.update(cx, |view, cx| {
                let now_ms = view.morph_now_ms();
                view.shell.update_display_refresh_mhz(mhz, now_ms);
                cx.notify();
            });
        });
        let weak_thermal = cx.entity().downgrade();
        let thermal_sub = cx.on_thermal_state_change(move |cx| {
            let thermal = map_gpui_thermal(cx.thermal_state());
            let low_power = cx.power_mode() == PowerMode::LowPower;
            let _ = weak_thermal.update(cx, |view, cx| {
                let now_ms = view.morph_now_ms();
                view.shell.update_platform_thermal_state(thermal, now_ms);
                view.shell.update_platform_low_power(low_power, now_ms);
                cx.notify();
            });
        });
        let initial_prefers_dark = window_appearance_prefers_dark(window.appearance());
        let _ = self.apply_os_window_appearance(initial_prefers_dark);
        let appearance_sub = cx.observe_window_appearance(window, |view, window, cx| {
            let prefers_dark = window_appearance_prefers_dark(window.appearance());
            if view.apply_os_window_appearance(prefers_dark) {
                cx.notify();
            }
        });
        let activation_sub = cx.observe_window_activation(window, |view, window, cx| {
            let active = window.is_window_active();
            if !active {
                view.window_controls_hovered = false;
                view.caption_zone_hovered = false;
            }
            view.set_window_dormant(!active);
            cx.notify();
        });
        let visibility_sub =
            cx.observe_window_visibility(window, |view, visibility, window, cx| {
                let dormant = matches!(visibility, gpui::WindowVisibility::Hidden)
                    || !window.is_window_active();
                if dormant {
                    view.window_controls_hovered = false;
                    view.caption_zone_hovered = false;
                }
                view.set_window_dormant(dormant);
                cx.notify();
            });
        // Flush dirty editor drafts to the hot-exit journal on every quit path. The write runs
        // synchronously in the closure body, before the shutdown future timeout.
        let quit_sub = cx.on_app_quit(|view: &mut Self, _cx: &mut Context<'_, Self>| {
            view.persist_hotexit_on_quit();
            async {}
        });
        self.platform_subscriptions.push(appearance_sub);
        self.platform_subscriptions.push(display_sub);
        self.platform_subscriptions.push(thermal_sub);
        self.platform_subscriptions.push(activation_sub);
        self.platform_subscriptions.push(visibility_sub);
        self.platform_subscriptions.push(quit_sub);
    }

    /// Updates cached OS polarity and switches the active theme when in `System` mode.
    ///
    /// Preserves the active Vyuha or community family and `cvd_safe` state. Explicit CLI/env
    /// theme pins, explicit `Light`/`Dark` modes, and high-contrast themes are never overridden.
    pub fn apply_os_window_appearance(&mut self, prefers_dark: bool) -> bool {
        self.os_prefers_dark = prefers_dark;
        if self.theme_polarity_pinned
            || self.zed_delta.settings.theme.mode != srx_kit::ZedThemeMode::System
            || self.shell.theme_ref().is_high_contrast()
        {
            return false;
        }
        let prev = self.shell.theme_ref();
        let next = self
            .shell
            .set_theme_polarity(srx_kit::ThemePolarityMode::System, !prefers_dark);
        next != prev
    }
}

/// Live `srxd` session IDs and surface state carried across in-process `cx.open_window(...)` reopen.
#[derive(Debug, Clone)]
pub struct WindowReopenSnapshot {
    pub state_dir: Option<std::path::PathBuf>,
    pub workspace_root: Option<std::path::PathBuf>,
    pub selected_worktree: Option<String>,
    pub selected_run: Option<String>,
    pub selected_session: Option<String>,
    pub session_cursors: std::collections::BTreeMap<String, u64>,
    pub kiosk_tv: bool,
    pub theme_id: ThemeId,
    pub cvd_safe: bool,
    pub theme_polarity_pinned: bool,
    pub backdrop_mode: srx_kit::BackdropMode,
    pub requested_profile: Option<srx_proto::FidelityProfile>,
    pub requested_level_pct: Option<u8>,
    pub chrome_opacity_requested_pct: Option<u8>,
    pub org_mdm_min_opacity_pct: Option<u8>,
    pub safe_graphics: bool,
}

/// Computes the effective backdrop mode for native window open or reopen, refusing `Vibrancy`
/// whenever `--safe-graphics`, `OrgMdm` `100%` floor, kiosk, high-contrast, `ShunyaDark`, or
/// non-macOS Track A `Gfx-M1` locks chrome to opaque.
#[must_use]
pub fn resolve_reopen_effective_backdrop(
    snapshot: &WindowReopenSnapshot,
    os: &str,
) -> srx_kit::BackdropMode {
    let locked_opaque = snapshot.safe_graphics
        || snapshot.kiosk_tv
        || snapshot.theme_id.is_high_contrast()
        || snapshot.theme_id == ThemeId::ShunyaDark
        || !matches!(os.as_bytes(), b"macos")
        || snapshot.org_mdm_min_opacity_pct.is_some_and(|m| m >= 100);
    if locked_opaque {
        return srx_kit::BackdropMode::Opaque;
    }
    if snapshot.chrome_opacity_requested_pct.is_none()
        && snapshot.backdrop_mode == srx_kit::BackdropMode::Opaque
    {
        return srx_kit::BackdropMode::Opaque;
    }
    let effective_opacity = snapshot
        .chrome_opacity_requested_pct
        .unwrap_or(srx_kit::DEFAULT_CHROME_OPACITY_PCT)
        .max(snapshot.org_mdm_min_opacity_pct.unwrap_or(0));
    if effective_opacity < 100 {
        srx_kit::BackdropMode::Vibrancy
    } else {
        snapshot.backdrop_mode
    }
}

/// Replaces the current native window in-process via `cx.open_window(...)`, preserving `srxd` session IDs.
///
/// Only closes `old_window` after the replacement window opens successfully.
#[cfg(feature = "gpui-native")]
pub fn reopen_native_window_preserving_sessions(
    snapshot: WindowReopenSnapshot,
    old_window: &mut Window,
    cx: &mut App,
) {
    let font_dirs = default_sidecar_font_dirs(std::env::current_exe().ok().as_deref());
    let bounds = old_window.bounds();
    let old_handle = old_window.window_handle();
    #[cfg(target_os = "macos")]
    let titlebar = Some(TitlebarOptions {
        title: Some(SharedString::from("Sharbh")),
        appears_transparent: true,
        traffic_light_position: Some(point(px(14.0), px(14.0))),
    });
    #[cfg(target_os = "windows")]
    let titlebar = Some(TitlebarOptions {
        title: Some(SharedString::from("Sharbh")),
        appears_transparent: true,
        ..Default::default()
    });
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let titlebar = Some(TitlebarOptions {
        title: Some(SharedString::from("Sharbh")),
        ..Default::default()
    });
    let initial_refresh_mhz = cx
        .active_display()
        .or_else(|| cx.primary_display())
        .and_then(|d| d.refresh_interval())
        .map(DesktopShell::refresh_mhz_from_interval)
        .unwrap_or(srx_kit::DEFAULT_REFRESH_MHZ);
    let effective_backdrop = resolve_reopen_effective_backdrop(&snapshot, std::env::consts::OS);
    let window_background = resolve_native_window_background(
        effective_backdrop,
        initial_refresh_mhz,
        snapshot.requested_profile,
        snapshot.kiosk_tv,
        snapshot.theme_id,
        cfg!(target_os = "macos"),
    );
    let snap = snapshot.clone();
    let opening = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(880.0), px(560.0))),
            titlebar,
            window_background,
            ..Default::default()
        },
        move |window, cx| {
            cx.new(|cx| {
                let handle = cx.focus_handle();
                let mut view = SharbhDesktopView::with_workspace_and_fonts_deferred(
                    snap.state_dir.clone(),
                    snap.workspace_root.clone(),
                    snap.kiosk_tv,
                    snap.theme_id,
                    snap.cvd_safe,
                    None,
                    &font_dirs,
                );
                view.selected_worktree = snap.selected_worktree.clone();
                view.selected_run = snap.selected_run.clone();
                view.selected_session = snap.selected_session.clone();
                view.session_cursors = snap.session_cursors.clone();
                view.theme_polarity_pinned = snap.theme_polarity_pinned;
                view.attach_native_platform_probes(window, cx);
                if !snap.kiosk_tv {
                    view.set_surface_config_path(srx_kit::user_global_surface_config_path());
                    let kill_switches =
                        srx_kernel::shader_interop::GraphicsKillSwitches::from_process_env(
                            snap.safe_graphics,
                        );
                    let _ = view.shell.set_graphics_kill_switches(kill_switches, 0);
                    let _ = view.shell.set_backdrop_mode(effective_backdrop, 0);
                    let _ = view.shell.set_chrome_opacity_pct(
                        snap.chrome_opacity_requested_pct,
                        snap.org_mdm_min_opacity_pct,
                        kill_switches.safe_graphics,
                    );
                    view.shell.latch_chrome_opacity_on_window_open();
                    if let Some(profile) = snap.requested_profile {
                        let pct = snap
                            .requested_level_pct
                            .unwrap_or_else(|| profile.default_level_pct());
                        let _ = view.shell.set_morph_slider(false, pct, Some(profile), 0);
                    }
                }
                view.set_focus_handle(handle.clone());
                view.bootstrap_interactive_window();
                window.focus(&handle, cx);
                view
            })
        },
    );
    cx.spawn(async move |cx| {
        if opening.await.is_ok() {
            let _ = old_handle.update(cx, |_, window, _| {
                window.remove_window();
            });
        }
    })
    .detach();
}

/// Parameters for [`run_native_bench`] measuring live native GPUI frame latency and RSS.
#[derive(Debug, Clone, Copy)]
pub struct NativeBenchOptions {
    pub width_px: f32,
    pub height_px: f32,
    pub frames: u64,
    pub as_json: bool,
}

/// Launches the native GPUI desktop window connected to optional `state_dir` and `workspace_root`.
#[cfg(feature = "gpui-native")]
pub fn run_native_window(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
) -> Result<(), String> {
    run_native_window_with_fonts(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        None,
    )
}

/// Launches the native GPUI desktop window and registers verified sidecar fonts when requested.
#[cfg(feature = "gpui-native")]
pub fn run_native_window_with_fonts(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
) -> Result<(), String> {
    let user_cfg = srx_kit::read_user_global_surface_config();
    let backdrop_mode = user_cfg
        .backdrop_mode
        .unwrap_or(srx_kit::BackdropMode::Auto);
    let requested_profile = match user_cfg.profile {
        Some(srx_kit::SurfaceProfilePref::Fixed(p)) => Some(p),
        Some(srx_kit::SurfaceProfilePref::Auto) | None => None,
    };
    run_native_window_with_morph_level(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        backdrop_mode,
        requested_profile,
        user_cfg.level_pct,
    )
}

/// Launches the native GPUI desktop window with optional sidecar fonts, backdrop mode, and fidelity pin.
#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_morph(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
) -> Result<(), String> {
    run_native_window_with_morph_level(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        backdrop_mode,
        requested_profile,
        None,
    )
}

#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_morph_level(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
) -> Result<(), String> {
    run_native_window_with_surface_config(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        backdrop_mode,
        requested_profile,
        requested_level_pct,
        None,
        None,
        false,
    )
}

#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_surface_config(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
    chrome_opacity_pct: Option<u8>,
    org_mdm_min_opacity_pct: Option<u8>,
    safe_graphics: bool,
) -> Result<(), String> {
    run_native_window_with_app_mode(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        backdrop_mode,
        requested_profile,
        requested_level_pct,
        chrome_opacity_pct,
        org_mdm_min_opacity_pct,
        safe_graphics,
        false,
        None,
        crate::app_mode::RuntimePosture::AdeCedarSandbox,
    )
}

#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_app_mode(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
    chrome_opacity_pct: Option<u8>,
    org_mdm_min_opacity_pct: Option<u8>,
    safe_graphics: bool,
    theme_polarity_pinned: bool,
    app_mode: Option<crate::app_mode::StandaloneAppMode>,
    posture: crate::app_mode::RuntimePosture,
) -> Result<(), String> {
    gpui_platform::application()
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            crate::daemon::register_ui_main_thread();
            if std::env::var_os("SRX_STRICT_MAIN_THREAD_IPC").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                crate::daemon::set_strict_main_thread_ipc_guard(true);
            }
            let boot_started = std::time::Instant::now();
            let font_dirs = default_sidecar_font_dirs(std::env::current_exe().ok().as_deref());
            let requested_font_profile = font_profile.clone();
            let bounds = Bounds::centered(None, size(px(1360.0), px(860.0)), cx);
            let dir = state_dir.clone();
            let ws = workspace_root.clone();
            let ws_for_scan = workspace_root.clone();
            #[cfg(target_os = "macos")]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh")),
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.0), px(14.0))),
            });
            #[cfg(target_os = "windows")]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh")),
                appears_transparent: true,
                ..Default::default()
            });
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh")),
                ..Default::default()
            });
            let initial_refresh_mhz = cx
                .active_display()
                .or_else(|| cx.primary_display())
                .and_then(|d| d.refresh_interval())
                .map(DesktopShell::refresh_mhz_from_interval)
                .unwrap_or(srx_kit::DEFAULT_REFRESH_MHZ);
            let boot_snapshot = WindowReopenSnapshot {
                state_dir: state_dir.clone(),
                workspace_root: workspace_root.clone(),
                selected_worktree: None,
                selected_run: None,
                selected_session: None,
                session_cursors: std::collections::BTreeMap::new(),
                kiosk_tv,
                theme_id,
                cvd_safe,
                theme_polarity_pinned,
                backdrop_mode,
                requested_profile,
                requested_level_pct,
                chrome_opacity_requested_pct: chrome_opacity_pct,
                org_mdm_min_opacity_pct,
                safe_graphics,
            };
            let effective_backdrop =
                resolve_reopen_effective_backdrop(&boot_snapshot, std::env::consts::OS);
            let window_background = resolve_native_window_background(
                effective_backdrop,
                initial_refresh_mhz,
                requested_profile,
                kiosk_tv,
                theme_id,
                cfg!(target_os = "macos"),
            );
            let opening = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(880.0), px(560.0))),
                    titlebar,
                    window_background,
                    ..Default::default()
                },
                move |window, cx| {
                    cx.new(|cx| {
                        let handle = cx.focus_handle();
                        // Boot Frame 0 immediately on SystemNative fonts; verify sidecars & scan off-thread.
                        let mut view = SharbhDesktopView::with_workspace_and_fonts_deferred(
                            dir,
                            ws,
                            kiosk_tv,
                            theme_id,
                            cvd_safe,
                            None,
                            &font_dirs,
                        );
                        view.theme_polarity_pinned = theme_polarity_pinned;
                        view.restore_surface_preferences(srx_kit::read_user_global_surface_config());
                        view.attach_native_platform_probes(window, cx);
                        if !kiosk_tv {
                            view.set_surface_config_path(
                                srx_kit::user_global_surface_config_path(),
                            );
                            let kill_switches =
                                srx_kernel::shader_interop::GraphicsKillSwitches::from_process_env(
                                    safe_graphics,
                                );
                            let _ = view.shell.set_graphics_kill_switches(kill_switches, 0);
                            let _ = view.shell.set_backdrop_mode(effective_backdrop, 0);
                            let _ = view.shell.set_chrome_opacity_pct(
                                chrome_opacity_pct,
                                org_mdm_min_opacity_pct,
                                kill_switches.safe_graphics,
                            );
                            view.shell.latch_chrome_opacity_on_window_open();
                            if let Some(profile) = requested_profile {
                                let pct = requested_level_pct
                                    .unwrap_or_else(|| profile.default_level_pct());
                                let _ = view.shell.set_morph_slider(false, pct, Some(profile), 0);
                            }
                        }
                        view.set_focus_handle(handle.clone());
                        if let Some(mode) = app_mode {
                            view.shell.set_standalone_app(mode, posture.clone());
                        }
                        view.bootstrap_interactive_window();
                        let open_ms = boot_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        view.shell.record_boot_phase_ms("window_open", open_ms);
                        window.focus(&handle, cx);
                        let bg_font_dirs = font_dirs.clone();
                        let bg_font_slug = requested_font_profile.clone();
                        let bg_ws = ws_for_scan.clone();
                        cx.spawn(async move |this: WeakEntity<SharbhDesktopView>, cx: &mut AsyncApp| {
                            // 1. Start persistent 3-lane DaemonWorker and queue initial Refresh (Lane 2).
                            let _ = this.update(cx, |this, cx| {
                                this.pending_deferred_sync = false;
                                this.start_daemon_worker(cx);
                                if this.shell.daemon_state_dir().is_some() {
                                    let _ = this.submit_daemon_action(
                                        DesktopLiveAction::Refresh,
                                        None,
                                        true,
                                    );
                                }
                                this.start_live_stream_loop(cx);
                                cx.notify();
                            });
                            // 2. Run bg_font_verify off-thread BEFORE workspace.rescan().
                            if let Some(slug) = bg_font_slug
                                && slug != "system-native"
                            {
                                let font_t0 = std::time::Instant::now();
                                let font_res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        let resolved = resolve_desktop_font_profile(&slug, &bg_font_dirs);
                                        let raw_bytes = if resolved.sidecar_fonts.is_empty() {
                                            Ok(Vec::new())
                                        } else {
                                            load_verified_sidecar_font_bytes(&resolved)
                                        };
                                        (resolved, raw_bytes)
                                    })
                                    .await;
                                let verify_ms =
                                    font_t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                                let _ = this.update(cx, |this, cx| {
                                    let (mut resolved, raw_bytes) = font_res;
                                    if let Ok(bytes) = raw_bytes {
                                        if !bytes.is_empty() {
                                            let cows: Vec<Cow<'static, [u8]>> =
                                                bytes.into_iter().map(Cow::Owned).collect();
                                            if let Err(err) = cx.text_system().add_fonts(cows) {
                                                eprintln!(
                                                    "warning: sidecar font registration failed: {err}"
                                                );
                                                resolved = resolve_desktop_font_profile(
                                                    "system-native",
                                                    &[],
                                                );
                                            }
                                        }
                                    } else {
                                        resolved =
                                            resolve_desktop_font_profile("system-native", &[]);
                                    }
                                    this.shell.apply_resolved_font_profile(resolved);
                                    this.shell
                                        .record_boot_phase_ms("bg_font_verify", verify_ms);
                                    this.mark_region_dirty(PartRegion::MainStage);
                                    this.mark_region_dirty(PartRegion::TerminalDock);
                                    cx.notify();
                                });
                            }
                            // 3. Scan workspace off-thread after font verification.
                            if let Some(root) = bg_ws {
                                let scan_t0 = std::time::Instant::now();
                                let scan_res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        crate::workspace::WorkspaceExplorer::scan_dir(&root)
                                    })
                                    .await;
                                let scan_ms =
                                    scan_t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                                let _ = this.update(cx, |this, cx| {
                                    match scan_res {
                                        Ok(files) => {
                                            let count = files.len();
                                            this.workspace.files = files;
                                            this.shell.boot_state.workspace_scan_deferred = false;
                                            if this.status_message.starts_with("No daemon path set.")
                                                || this.status_message.starts_with("Connecting")
                                            {
                                                this.status_message =
                                                    format!("Indexed {count} workspace files.");
                                            }
                                        }
                                        Err(err) => {
                                            this.status_message =
                                                format!("Workspace scan failed: {err}");
                                        }
                                    }
                                    this.shell.record_boot_phase_ms("workspace_scan", scan_ms);
                                    this.mark_region_dirty(PartRegion::WorkspaceRail);
                                    this.mark_region_dirty(PartRegion::MainStage);
                                    this.mark_region_dirty(PartRegion::StatusBar);
                                    cx.notify();
                                });
                            }
                        })
                        .detach();
                        view
                    })
                },
            );
            cx.spawn(async move |cx| {
                if let Err(err) = opening.await {
                    eprintln!("error: failed to open GPUI window: {err}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        });
    Ok(())
}

#[cfg(feature = "gpui-native")]
struct NativeBenchState {
    frames_target: u64,
    frames_done: u64,
    started: std::time::Instant,
    last_frame: std::time::Instant,
    deadline: std::time::Instant,
    samples_us: Vec<u64>,
    rss_before_bytes: Option<u64>,
    window_background: &'static str,
    as_json: bool,
    theme_slug: &'static str,
    view: WeakEntity<SharbhDesktopView>,
}

#[cfg(feature = "gpui-native")]
fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}

#[cfg(feature = "gpui-native")]
fn schedule_native_bench_frame(
    state: std::rc::Rc<std::cell::RefCell<NativeBenchState>>,
    window: &mut Window,
) {
    let next_state = std::rc::Rc::clone(&state);
    window.on_next_frame(move |window, cx| {
        let now = std::time::Instant::now();
        let done = {
            let mut st = next_state.borrow_mut();
            let frame_us = now
                .duration_since(st.last_frame)
                .as_micros()
                .min(u128::from(u64::MAX)) as u64;
            st.last_frame = now;
            st.samples_us.push(frame_us);
            st.frames_done = st.frames_done.saturating_add(1);
            st.frames_done >= st.frames_target || now >= st.deadline
        };

        if !done {
            let view = next_state.borrow().view.clone();
            let _ = view.update(cx, |_, cx| cx.notify());
            window.refresh();
            schedule_native_bench_frame(next_state, window);
            return;
        }

        let vp = window.viewport_size();
        let scale_factor = window.scale_factor();
        let logical_w = f32::from(vp.width);
        let logical_h = f32::from(vp.height);
        let backing_w = (logical_w * scale_factor).round().max(0.0) as u32;
        let backing_h = (logical_h * scale_factor).round().max(0.0) as u32;
        let rss_after_bytes = srx_sys::detect_self_rss_bytes();

        let (frames_target, frames_done, timed_out, elapsed_ms, mut samples_us, rss_before_bytes, window_background, as_json, theme_slug, view) = {
            let mut st = next_state.borrow_mut();
            let elapsed = now
                .duration_since(st.started)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            let timed_out = st.frames_done < st.frames_target && now >= st.deadline;
            let samples = std::mem::take(&mut st.samples_us);
            (
                st.frames_target,
                st.frames_done,
                timed_out,
                elapsed,
                samples,
                st.rss_before_bytes,
                st.window_background,
                st.as_json,
                st.theme_slug,
                st.view.clone(),
            )
        };
        samples_us.sort_unstable();
        let p50_us = percentile_us(&samples_us, 50);
        let p95_us = percentile_us(&samples_us, 95);
        let p99_us = percentile_us(&samples_us, 99);
        let max_us = samples_us.last().copied().unwrap_or(0);
        let (fidelity, backdrop, refresh_mhz, clamp_reason, blur_enabled) = view
            .read_with(cx, |v, _| {
                let intent = v.shell.active_effect_intent();
                let clamp = v
                    .shell
                    .morph_slider
                    .clamp_reason
                    .map(srx_kit::ClampReason::as_str);
                (
                    v.shell.morph_engine.active_profile().as_str(),
                    v.shell.host_snapshot.backdrop_mode.as_str(),
                    v.shell.host_snapshot.display_refresh_mhz,
                    clamp,
                    intent.blur_enabled,
                )
            })
            .unwrap_or(("unknown", "unknown", 0, None, false));
        let backend = native_backend_label();
        if as_json {
            let payload = serde_json::json!({
                "backend": backend,
                "theme": theme_slug,
                "fidelity": fidelity,
                "backdrop": backdrop,
                "blur_enabled": blur_enabled,
                "clamp_reason": clamp_reason,
                "window_background": window_background,
                "frames": frames_done,
                "frames_target": frames_target,
                "timed_out": timed_out,
                "logical_w": logical_w,
                "logical_h": logical_h,
                "scale_factor": scale_factor,
                "backing_w": backing_w,
                "backing_h": backing_h,
                "refresh_mhz": refresh_mhz,
                "elapsed_ms": elapsed_ms,
                "p50_us": p50_us,
                "p95_us": p95_us,
                "p99_us": p99_us,
                "max_us": max_us,
                "rss_before_bytes": rss_before_bytes,
                "rss_after_bytes": rss_after_bytes,
            });
            println!("{payload}");
        } else {
            println!(
                "srx-ui native-bench: backend={backend} theme={theme_slug} fidelity={fidelity} backdrop={backdrop} blur_enabled={blur_enabled} clamp_reason={} bg={window_background} backing={backing_w}x{backing_h} scale={scale_factor:.2} refresh_mhz={refresh_mhz} frames={frames_done}/{frames_target} timed_out={timed_out} elapsed_ms={elapsed_ms} p50_us={p50_us} p95_us={p95_us} p99_us={p99_us} max_us={max_us} rss_before={} rss_after={}",
                clamp_reason.unwrap_or("none"),
                rss_before_bytes.unwrap_or(0),
                rss_after_bytes.unwrap_or(0),
            );
        }
        window.remove_window();
        cx.quit();
    });
}

/// Benchmarks native GPUI window rendering across `bench.frames` frames and prints telemetry.
#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_bench(
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
    bench: NativeBenchOptions,
) -> Result<(), String> {
    let rss_before_bytes = srx_sys::detect_self_rss_bytes();
    let error_slot: std::rc::Rc<std::cell::RefCell<Option<String>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let open_err_slot = std::rc::Rc::clone(&error_slot);

    gpui_platform::application()
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            crate::daemon::register_ui_main_thread();
            let bounds = Bounds::centered(None, size(px(bench.width_px), px(bench.height_px)), cx);
            #[cfg(target_os = "macos")]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh Bench")),
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.0), px(14.0))),
            });
            #[cfg(target_os = "windows")]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh Bench")),
                appears_transparent: true,
                ..Default::default()
            });
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh Bench")),
                ..Default::default()
            });
            let initial_refresh_mhz = cx
                .active_display()
                .or_else(|| cx.primary_display())
                .and_then(|d| d.refresh_interval())
                .map(DesktopShell::refresh_mhz_from_interval)
                .unwrap_or(srx_kit::DEFAULT_REFRESH_MHZ);
            let window_background = resolve_native_window_background(
                backdrop_mode,
                initial_refresh_mhz,
                requested_profile,
                kiosk_tv,
                theme_id,
                cfg!(target_os = "macos"),
            );
            let window_background_label = match window_background {
                WindowBackgroundAppearance::Opaque => "opaque",
                WindowBackgroundAppearance::Transparent => "transparent",
                WindowBackgroundAppearance::Blurred => "blurred",
                WindowBackgroundAppearance::MicaBackdrop => "mica",
                WindowBackgroundAppearance::MicaAltBackdrop => "mica_alt",
            };
            let opening = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(320.0), px(240.0))),
                    titlebar,
                    window_background,
                    ..Default::default()
                },
                move |window, cx| {
                    let entity = cx.new(|cx| {
                        let handle = cx.focus_handle();
                        let mut view = SharbhDesktopView::with_workspace_and_fonts_deferred(
                            None,
                            None,
                            kiosk_tv,
                            theme_id,
                            cvd_safe,
                            None,
                            &[],
                        );
                        view.attach_native_platform_probes(window, cx);
                        if !kiosk_tv {
                            let _ = view.shell.set_backdrop_mode(backdrop_mode, 0);
                            if let Some(profile) = requested_profile {
                                let pct = requested_level_pct
                                    .unwrap_or_else(|| profile.default_level_pct());
                                let _ = view.shell.set_morph_slider(false, pct, Some(profile), 0);
                                if (profile as u8) > (srx_proto::FidelityProfile::Flat as u8) {
                                    for t_ms in [
                                        5_500u64, 6_000, 11_500, 12_000, 17_500, 18_000, 23_500,
                                        24_000,
                                    ] {
                                        let _ = view.shell.evaluate_morph(t_ms);
                                    }
                                }
                            }
                        }
                        view.set_focus_handle(handle.clone());
                        view.bootstrap_interactive_window();
                        window.focus(&handle, cx);
                        view
                    });
                    let now = std::time::Instant::now();
                    let state = std::rc::Rc::new(std::cell::RefCell::new(NativeBenchState {
                        frames_target: bench.frames.max(1),
                        frames_done: 0,
                        started: now,
                        last_frame: now,
                        deadline: now + std::time::Duration::from_secs(30),
                        samples_us: Vec::with_capacity(bench.frames.min(10_000) as usize),
                        rss_before_bytes,
                        window_background: window_background_label,
                        as_json: bench.as_json,
                        theme_slug: theme_id.slug(),
                        view: entity.downgrade(),
                    }));
                    schedule_native_bench_frame(state, window);
                    window.refresh();
                    entity
                },
            );
            cx.spawn(async move |cx| {
                if let Err(err) = opening.await {
                    *open_err_slot.borrow_mut() =
                        Some(format!("failed to open GPUI bench window: {err}"));
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        });

    if let Some(err) = error_slot.borrow_mut().take() {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_native_window_background_gates_vibrancy_and_safety_floors() {
        let expected_vibrancy = if cfg!(target_os = "windows") {
            WindowBackgroundAppearance::MicaBackdrop
        } else {
            WindowBackgroundAppearance::Blurred
        };
        assert_eq!(
            resolve_native_window_background(
                srx_kit::BackdropMode::Auto,
                120_000,
                Some(srx_proto::FidelityProfile::Layered),
                false,
                ThemeId::SharbhDark,
                true,
            ),
            expected_vibrancy
        );
        assert_eq!(
            resolve_native_window_background(
                srx_kit::BackdropMode::Auto,
                120_000,
                Some(srx_proto::FidelityProfile::Optical),
                false,
                ThemeId::SharbhDark,
                true,
            ),
            expected_vibrancy
        );
        for (profile, refresh_mhz, kiosk, theme) in [
            (
                srx_proto::FidelityProfile::Flat,
                120_000,
                false,
                ThemeId::SharbhDark,
            ),
            (
                srx_proto::FidelityProfile::Balanced,
                120_000,
                false,
                ThemeId::SharbhDark,
            ),
            (
                srx_proto::FidelityProfile::Layered,
                240_000,
                false,
                ThemeId::SharbhDark,
            ),
            (
                srx_proto::FidelityProfile::Layered,
                120_000,
                true,
                ThemeId::SharbhDark,
            ),
            (
                srx_proto::FidelityProfile::Layered,
                120_000,
                false,
                ThemeId::ShunyaDark,
            ),
            (
                srx_proto::FidelityProfile::Layered,
                120_000,
                false,
                ThemeId::HcDark,
            ),
        ] {
            assert_eq!(
                resolve_native_window_background(
                    srx_kit::BackdropMode::Auto,
                    refresh_mhz,
                    Some(profile),
                    kiosk,
                    theme,
                    true,
                ),
                WindowBackgroundAppearance::Opaque
            );
        }
    }
}
