//! Desktop `StranglerSeam` surface backend, GPU circuit breaker, and headless RGBA8 rasterizer.

use srx_icons::theme::{ThemeId, ThemeSpec};
use srx_kit::{
    BackdropMode, DEFAULT_REFRESH_MHZ, GpuAdapterKind, HostCapabilitySnapshot, PowerSource,
    ProbeHealth, ProbeHealthMap, RemoteKind, SurfaceError, ThermalLevel, WorkspaceMode,
};
use srx_sys::{
    RawGpuKind, RawHostProbes, RawPowerState, RawProbeStatus, RawRemoteState, RawThermalState,
};
use std::collections::VecDeque;

/// Maximum GPU device resets allowed inside [`GPU_RESET_WINDOW_SECS`] before software fallback.
pub const GPU_RESET_TRIP_COUNT: usize = 3;
/// Sliding window duration in seconds for [`GpuCircuitBreaker`] (`VER-SURF-31`).
pub const GPU_RESET_WINDOW_SECS: u64 = 60;
/// Active streaming frame rate target in Hz.
pub const ACTIVE_TICK_HZ: u32 = 60;
/// Maximum refresh rate target in Hz for read-only TV kiosk wallboards (`INV-SURF-10`).
pub const TV_KIOSK_TICK_HZ: u32 = 2;
/// Default headless smoke frame width in pixels.
pub const HEADLESS_FRAME_WIDTH: u32 = 160;
/// Default headless smoke frame height in pixels.
pub const HEADLESS_FRAME_HEIGHT: u32 = 96;

/// Hardware or software rendering backend selection (`specs/surfaces.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuBackend {
    Metal,
    DirectX,
    Vulkan,
    VulkanLavapipe,
    Warp,
}

impl GpuBackend {
    /// Returns `true` for CPU software fallback backends.
    pub const fn is_software(self) -> bool {
        matches!(self, Self::VulkanLavapipe | Self::Warp)
    }

    /// Returns a stable lowercase identifier for diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::DirectX => "directx",
            Self::Vulkan => "vulkan",
            Self::VulkanLavapipe => "vulkan-lavapipe",
            Self::Warp => "warp",
        }
    }
}

/// Selects the default hardware backend for a target operating system name.
pub fn select_default_backend(os: &str) -> GpuBackend {
    match os {
        "macos" => GpuBackend::Metal,
        "windows" => GpuBackend::DirectX,
        _ => GpuBackend::Vulkan,
    }
}

/// Selects the deterministic software fallback backend for a target operating system name.
pub fn software_fallback_for(os: &str) -> GpuBackend {
    if os == "windows" {
        GpuBackend::Warp
    } else {
        GpuBackend::VulkanLavapipe
    }
}

/// Trips from hardware rendering to software fallback after `3` resets in `60 s` (`VER-SURF-31`).
#[derive(Debug, Clone)]
pub struct GpuCircuitBreaker {
    active: GpuBackend,
    fallback: GpuBackend,
    resets: VecDeque<u64>,
    tripped: bool,
}

impl GpuCircuitBreaker {
    /// Creates a breaker for the current OS default and fallback backends.
    pub fn for_os(os: &str) -> Self {
        Self::new(select_default_backend(os), software_fallback_for(os))
    }

    /// Creates a breaker with explicit hardware and software fallback backends.
    pub fn new(primary: GpuBackend, fallback: GpuBackend) -> Self {
        Self {
            active: primary,
            fallback,
            resets: VecDeque::new(),
            tripped: primary.is_software(),
        }
    }

    /// Records a device reset at `now_sec` and returns `true` if tripped to software fallback.
    pub fn record_reset(&mut self, now_sec: u64) -> bool {
        self.prune(now_sec);
        self.resets.push_back(now_sec);
        if self.resets.len() >= GPU_RESET_TRIP_COUNT {
            self.active = self.fallback;
            self.tripped = true;
        }
        self.tripped
    }

    /// Returns the number of device resets inside the sliding 60-second window.
    pub fn reset_count_in_window(&mut self, now_sec: u64) -> usize {
        self.prune(now_sec);
        self.resets.len()
    }

    /// Returns the currently active rendering backend.
    pub const fn active_backend(&self) -> GpuBackend {
        self.active
    }

    /// Returns `true` after software fallback activates.
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }

    fn prune(&mut self, now_sec: u64) {
        let cutoff = now_sec.saturating_sub(GPU_RESET_WINDOW_SECS);
        self.resets.retain(|&ts| ts >= cutoff && ts <= now_sec);
    }
}

/// Deterministic RGBA8 raster output produced by a [`SurfaceBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl RgbaFrame {
    /// Returns the pixel count (`width * height`).
    pub const fn pixel_count(&self) -> usize {
        (self.width as usize).saturating_mul(self.height as usize)
    }

    /// Reads an RGBA8 pixel tuple at `(x, y)` if inside bounds.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = (y as usize)
            .checked_mul(self.width as usize)?
            .checked_add(x as usize)?
            .checked_mul(4)?;
        let end = idx.checked_add(4)?;
        let slice = self.pixels.get(idx..end)?;
        Some([slice[0], slice[1], slice[2], slice[3]])
    }
}

/// First-party `StranglerSeam` trait decoupling `srx-ui` from any specific GPU crate (`ADR-0001`).
pub trait SurfaceBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn backend_kind(&self) -> GpuBackend;
    fn render_frame(
        &mut self,
        frame_index: u64,
        theme: &ThemeSpec,
        mode: WorkspaceMode,
    ) -> Result<RgbaFrame, SurfaceError>;
    fn tick_hz(&self, active_streaming: bool) -> u32;

    /// Reports display-native refresh rate in Hz when actively streaming, preserving `0 Hz` idle and `2 Hz` kiosk caps.
    fn native_tick_hz(&self, active_streaming: bool, refresh_mhz: u32) -> u32 {
        if !active_streaming {
            0
        } else if self.tick_hz(true) == TV_KIOSK_TICK_HZ {
            TV_KIOSK_TICK_HZ
        } else {
            let eff_mhz = if refresh_mhz == 0 {
                DEFAULT_REFRESH_MHZ
            } else {
                refresh_mhz
            };
            (eff_mhz / 1_000).max(1)
        }
    }
}

/// Converts pure-Rust `srx-sys` host probes into a policy-engine [`HostCapabilitySnapshot`].
pub fn host_snapshot_from_sys(
    probes: &RawHostProbes,
    theme_id: ThemeId,
    backdrop_mode: BackdropMode,
    refresh_mhz: u32,
) -> HostCapabilitySnapshot {
    let map_health = |status: RawProbeStatus| match status {
        RawProbeStatus::Live => ProbeHealth::Live,
        RawProbeStatus::Degraded => ProbeHealth::Degraded,
        RawProbeStatus::Unsupported => ProbeHealth::Unsupported,
    };
    let power_source = match probes.power_state {
        RawPowerState::Ac => PowerSource::Ac,
        RawPowerState::Battery => PowerSource::Battery,
        RawPowerState::LowPower => PowerSource::LowPower,
        RawPowerState::Unknown => PowerSource::Unknown,
    };
    let thermal_state = match probes.thermal_state {
        RawThermalState::Nominal => ThermalLevel::Nominal,
        RawThermalState::Fair => ThermalLevel::Fair,
        RawThermalState::Serious => ThermalLevel::Serious,
        RawThermalState::Critical => ThermalLevel::Critical,
        RawThermalState::Unknown => ThermalLevel::Unknown,
    };
    let remote_session = match probes.remote_state {
        RawRemoteState::Local => RemoteKind::Local,
        RawRemoteState::Ssh => RemoteKind::Ssh,
        RawRemoteState::Rdp => RemoteKind::Rdp,
        RawRemoteState::VirtualDisplay => RemoteKind::VirtualDisplay,
        RawRemoteState::Unknown => RemoteKind::Unknown,
    };
    let display_refresh_mhz = if refresh_mhz == 0 {
        DEFAULT_REFRESH_MHZ
    } else {
        refresh_mhz
    };
    let gpu_kind = match probes.gpu_kind {
        RawGpuKind::Hardware => GpuAdapterKind::Integrated,
        RawGpuKind::Software => GpuAdapterKind::Software,
        RawGpuKind::Virtual => GpuAdapterKind::Virtual,
        RawGpuKind::Unknown => GpuAdapterKind::Unknown,
    };
    let supports_verified_backdrop_blur = matches!(
        gpu_kind,
        GpuAdapterKind::Discrete | GpuAdapterKind::Integrated | GpuAdapterKind::Unified
    ) && matches!(remote_session, RemoteKind::Local)
        && !probes.os_reduced_transparency;
    HostCapabilitySnapshot {
        display_refresh_mhz,
        vrr_capable: None,
        oled_panel_hint: None,
        gpu_kind,
        supports_verified_backdrop_blur,
        total_ram_bytes: probes.total_ram_bytes,
        available_ram_bytes: probes.available_ram_bytes,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
        power_source,
        thermal_state,
        psi_some_avg10_bps: probes.psi_some_avg10_bps,
        remote_session,
        os_reduced_motion: probes.os_reduced_motion,
        os_reduced_transparency: probes.os_reduced_transparency,
        high_contrast: theme_id.is_high_contrast(),
        true_black_oled: theme_id == ThemeId::ShunyaDark,
        backdrop_mode,
        display_color_space: srx_kit::DisplayColorSpace::Srgb,
        max_refresh_hz: None,
        org_mdm_max_fidelity: None,
        health: ProbeHealthMap {
            display: ProbeHealth::Unsupported,
            gpu: map_health(probes.gpu_status),
            memory: map_health(probes.memory_status),
            power: map_health(probes.power_status),
            thermal: map_health(probes.thermal_status),
            remote: map_health(probes.remote_status),
            accessibility: map_health(probes.accessibility_status),
        },
    }
}

/// Pure-Rust deterministic headless backend requiring zero GPU drivers or windowing libraries.
#[derive(Debug, Clone)]
pub struct HeadlessDesktopBackend {
    width: u32,
    height: u32,
    kind: GpuBackend,
}

impl Default for HeadlessDesktopBackend {
    fn default() -> Self {
        Self::new(
            HEADLESS_FRAME_WIDTH,
            HEADLESS_FRAME_HEIGHT,
            software_fallback_for(std::env::consts::OS),
        )
    }
}

impl HeadlessDesktopBackend {
    /// Creates a deterministic headless backend with explicit dimensions and backend label.
    pub const fn new(width: u32, height: u32, kind: GpuBackend) -> Self {
        Self {
            width,
            height,
            kind,
        }
    }
}

impl SurfaceBackend for HeadlessDesktopBackend {
    fn name(&self) -> &'static str {
        "headless-desktop"
    }

    fn backend_kind(&self) -> GpuBackend {
        self.kind
    }

    fn render_frame(
        &mut self,
        frame_index: u64,
        theme: &ThemeSpec,
        mode: WorkspaceMode,
    ) -> Result<RgbaFrame, SurfaceError> {
        if self.width == 0
            || self.height == 0
            || self.width > crate::security::MAX_IMAGE_DIM
            || self.height > crate::security::MAX_IMAGE_DIM
        {
            return Err(SurfaceError::Platform(format!(
                "headless frame dimensions out of range: {}x{}",
                self.width, self.height
            )));
        }
        let byte_len = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| SurfaceError::Platform("frame byte length overflow".to_owned()))?;
        let mut pixels = vec![0u8; byte_len];
        let rail_end = match mode {
            WorkspaceMode::ThreadFirst => self.width / 4,
            WorkspaceMode::IdeFull => self.width / 5,
        };
        let header_end = (self.height / 8).max(4);
        let footer_start = self.height.saturating_sub(header_end);
        let pulse_x = if self.width > 0 {
            (frame_index as u32) % self.width
        } else {
            0
        };

        let chrome = theme.chrome();
        let width_usize = self.width as usize;
        let height_usize = self.height as usize;
        let row_bytes = width_usize * 4;
        let header_rows_end = header_end.min(self.height) as usize;
        let body_rows_end = footer_start.clamp(header_end, self.height) as usize;
        let rail_end_usize = (rail_end as usize).min(width_usize);
        let third = (self.width / 3) as usize;
        let two_thirds = ((self.width * 2) / 3) as usize;

        if header_rows_end > 0 {
            let mut header_row = vec![0u8; row_bytes];
            let c = chrome.bg_recessed;
            fill_rgba_span(&mut header_row, 0, width_usize, [c.r, c.g, c.b, c.a]);
            for row in pixels[..header_rows_end * row_bytes].chunks_exact_mut(row_bytes) {
                row.copy_from_slice(&header_row);
            }
        }

        if body_rows_end > header_rows_end {
            let mut body_row = vec![0u8; row_bytes];
            let elev = chrome.bg_elevated;
            let canvas = chrome.bg_canvas;
            fill_rgba_span(
                &mut body_row,
                0,
                rail_end_usize,
                [elev.r, elev.g, elev.b, elev.a],
            );
            fill_rgba_span(
                &mut body_row,
                rail_end_usize,
                width_usize,
                [canvas.r, canvas.g, canvas.b, canvas.a],
            );
            for row in pixels[header_rows_end * row_bytes..body_rows_end * row_bytes]
                .chunks_exact_mut(row_bytes)
            {
                row.copy_from_slice(&body_row);
            }
            let pulse_y = header_end.saturating_add(1) as usize;
            let pulse_x_usize = pulse_x as usize;
            if pulse_y >= header_rows_end
                && pulse_y < body_rows_end
                && pulse_x_usize >= rail_end_usize
                && pulse_x_usize < width_usize
            {
                let ring = chrome.focus_ring;
                let idx = pulse_y * row_bytes + pulse_x_usize * 4;
                pixels[idx..idx + 4].copy_from_slice(&[ring.r, ring.g, ring.b, ring.a]);
            }
        }

        if body_rows_end < height_usize {
            let mut footer_row = vec![0u8; row_bytes];
            let pass = chrome.status_pass;
            let accent = chrome.accent_primary;
            let fg = chrome.fg_primary;
            fill_rgba_span(
                &mut footer_row,
                0,
                third.min(width_usize),
                [pass.r, pass.g, pass.b, pass.a],
            );
            fill_rgba_span(
                &mut footer_row,
                third.min(width_usize),
                two_thirds.min(width_usize),
                [accent.r, accent.g, accent.b, accent.a],
            );
            fill_rgba_span(
                &mut footer_row,
                two_thirds.min(width_usize),
                width_usize,
                [fg.r, fg.g, fg.b, fg.a],
            );
            for row in pixels[body_rows_end * row_bytes..].chunks_exact_mut(row_bytes) {
                row.copy_from_slice(&footer_row);
            }
        }

        Ok(RgbaFrame {
            width: self.width,
            height: self.height,
            pixels,
        })
    }

    fn tick_hz(&self, active_streaming: bool) -> u32 {
        if active_streaming { ACTIVE_TICK_HZ } else { 0 }
    }
}

/// Native GPUI surface backend descriptor wired into `DesktopShell` (`ADR-0001`).
///
/// Reports the active OS GPU backend name and enforces the `2 Hz` TV kiosk ceiling
/// and `0 Hz` dormant idle rate. Delegates smoke frames to [`HeadlessDesktopBackend`]
/// so deterministic headless callers work without requiring an active display server.
#[derive(Debug, Clone)]
pub struct GpuiSurfaceBackend {
    width: u32,
    height: u32,
    kind: GpuBackend,
    kiosk_tv: bool,
}

impl Default for GpuiSurfaceBackend {
    fn default() -> Self {
        Self::for_os(std::env::consts::OS, false)
    }
}

impl GpuiSurfaceBackend {
    /// Creates a GPUI surface backend descriptor with explicit dimensions, GPU kind, and kiosk flag.
    pub const fn new(width: u32, height: u32, kind: GpuBackend, kiosk_tv: bool) -> Self {
        Self {
            width,
            height,
            kind,
            kiosk_tv,
        }
    }

    /// Creates a default `1360x860` GPUI surface backend descriptor for the given OS name.
    pub fn for_os(os: &str, kiosk_tv: bool) -> Self {
        Self::new(1360, 860, select_default_backend(os), kiosk_tv)
    }
}

impl SurfaceBackend for GpuiSurfaceBackend {
    fn name(&self) -> &'static str {
        "gpui-native"
    }

    fn backend_kind(&self) -> GpuBackend {
        self.kind
    }

    fn render_frame(
        &mut self,
        frame_index: u64,
        theme: &ThemeSpec,
        mode: WorkspaceMode,
    ) -> Result<RgbaFrame, SurfaceError> {
        HeadlessDesktopBackend::new(self.width, self.height, self.kind).render_frame(
            frame_index,
            theme,
            mode,
        )
    }

    fn tick_hz(&self, active_streaming: bool) -> u32 {
        if !active_streaming {
            0
        } else if self.kiosk_tv {
            TV_KIOSK_TICK_HZ
        } else {
            ACTIVE_TICK_HZ
        }
    }
}

fn fill_rgba_span(row: &mut [u8], start_x: usize, end_x: usize, color: [u8; 4]) {
    if start_x >= end_x {
        return;
    }
    let start = start_x * 4;
    let end = end_x * 4;
    if let Some(slice) = row.get_mut(start..end) {
        for px in slice.as_chunks_mut::<4>().0 {
            *px = color;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::theme::{ThemeId, spec_for};

    fn reference_render(
        width: u32,
        height: u32,
        frame_index: u64,
        theme: &ThemeSpec,
        mode: WorkspaceMode,
    ) -> Vec<u8> {
        let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
        let rail_end = match mode {
            WorkspaceMode::ThreadFirst => width / 4,
            WorkspaceMode::IdeFull => width / 5,
        };
        let header_end = (height / 8).max(4);
        let footer_start = height.saturating_sub(header_end);
        let pulse_x = if width > 0 {
            (frame_index as u32) % width
        } else {
            0
        };
        let chrome = theme.chrome();
        for y in 0..height {
            for x in 0..width {
                let color = if y < header_end {
                    chrome.bg_recessed
                } else if y >= footer_start {
                    if x < width / 3 {
                        chrome.status_pass
                    } else if x < (width * 2) / 3 {
                        chrome.accent_primary
                    } else {
                        chrome.fg_primary
                    }
                } else if x < rail_end {
                    chrome.bg_elevated
                } else if x == pulse_x && y == header_end + 1 {
                    chrome.focus_ring
                } else {
                    chrome.bg_canvas
                };
                let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
                pixels[idx] = color.r;
                pixels[idx + 1] = color.g;
                pixels[idx + 2] = color.b;
                pixels[idx + 3] = color.a;
            }
        }
        pixels
    }

    #[test]
    fn headless_row_blit_matches_reference_pixel_for_pixel() {
        let theme = spec_for(ThemeId::SharbhDark, false);
        for (width, height) in [(160, 96), (12, 6), (8, 4)] {
            let mut backend =
                HeadlessDesktopBackend::new(width, height, GpuBackend::VulkanLavapipe);
            for mode in [WorkspaceMode::ThreadFirst, WorkspaceMode::IdeFull] {
                for frame_index in [0u64, 1, 40, 159] {
                    let frame = backend
                        .render_frame(frame_index, theme, mode)
                        .unwrap_or_else(|e| panic!("render_frame failed: {e}"));
                    let expected = reference_render(width, height, frame_index, theme, mode);
                    assert_eq!(
                        frame.pixels, expected,
                        "mismatch for {width}x{height} mode={mode:?} frame={frame_index}"
                    );
                }
            }
        }
    }

    #[test]
    fn gpui_surface_backend_reports_native_identity_and_kiosk_2hz_cap() {
        let mut mac_desktop = GpuiSurfaceBackend::for_os("macos", false);
        let mac_kiosk = GpuiSurfaceBackend::for_os("macos", true);
        let win_desktop = GpuiSurfaceBackend::for_os("windows", false);
        let linux_desktop = GpuiSurfaceBackend::for_os("linux", false);

        assert_eq!(mac_desktop.name(), "gpui-native");
        assert_eq!(mac_desktop.backend_kind(), GpuBackend::Metal);
        assert_eq!(win_desktop.backend_kind(), GpuBackend::DirectX);
        assert_eq!(linux_desktop.backend_kind(), GpuBackend::Vulkan);

        assert_eq!(mac_desktop.tick_hz(false), 0);
        assert_eq!(mac_desktop.tick_hz(true), ACTIVE_TICK_HZ);
        assert_eq!(mac_kiosk.tick_hz(false), 0);
        assert_eq!(mac_kiosk.tick_hz(true), TV_KIOSK_TICK_HZ);

        let theme = spec_for(ThemeId::SharbhDark, false);
        let frame = mac_desktop
            .render_frame(0, theme, WorkspaceMode::ThreadFirst)
            .unwrap_or_else(|e| panic!("gpui backend render_frame failed: {e}"));
        assert_eq!(frame.width, 1360);
        assert_eq!(frame.height, 860);
    }

    #[test]
    fn circuit_breaker_prunes_stale_entries_under_out_of_order_timestamps() {
        let mut breaker = GpuCircuitBreaker::for_os("linux");
        assert!(!breaker.record_reset(100));
        // Out-of-order earlier timestamp must not pin stale resets past the 60s window.
        assert!(!breaker.record_reset(10));
        assert_eq!(breaker.reset_count_in_window(120), 0);
        assert!(!breaker.is_tripped());

        let mut zero_backend = HeadlessDesktopBackend::new(0, 10, GpuBackend::VulkanLavapipe);
        let theme = spec_for(ThemeId::SharbhDark, false);
        assert!(
            zero_backend
                .render_frame(0, theme, WorkspaceMode::ThreadFirst)
                .is_err()
        );
    }
}
