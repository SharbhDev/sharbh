//! Zero-data `ThemeSpec` projections, 4 px grid constants, and OS monospace font resolution.

use crate::fonts::{DesktopFontProfile, ResolvedFontProfile};
use gpui::{Hsla, Rgba, SharedString};
use srx_icons::FileTint;
use srx_icons::community::{ThemePalette, ThemeRef};
use srx_icons::theme::{ChromeTokens, Rgba8, SafetyCapsuleStyle, SyntaxTokens, ThemeId, ThemeSpec};
#[allow(deprecated)]
pub use srx_kit::DensityProfile;
pub use srx_kit::density::{
    DensityClampReason, DensityMetrics, DensityResolution, DensitySource, PillPaddingMetrics,
    ThemePolarityMode, UiDensity, density_metrics, pill_padding_metrics, resolve_effective_density,
};

/// Derives terminal viewport `(pad_x, pad_y, inset_w, inset_h)` from [`DensityMetrics`].
///
/// At `Normal` (`item_gap_px = 8`), matches `(8.0, 8.0, 20.0, 16.0)`.
/// Font metrics (`TERM_FONT_PX`, `TERM_LINE_H`) remain fixed across density modes.
#[must_use]
pub const fn pty_padding_insets_px(metrics: DensityMetrics) -> (f32, f32, f32, f32) {
    let pad_x = metrics.item_gap_px as f32;
    let pad_y = metrics.item_gap_px as f32;
    (pad_x, pad_y, pad_x * 2.0 + 4.0, pad_y * 2.0)
}

/// 4 px spacing grid constants (`brand/DESIGN.md`).
pub const SP_1: f32 = 4.0;
pub const SP_2: f32 = 8.0;
pub const SP_3: f32 = 12.0;
pub const SP_4: f32 = 16.0;
pub const SP_6: f32 = 24.0;

/// Structural chrome metrics aligned to the 4 px grid.
pub const TITLEBAR_H: f32 = 40.0;
pub const STATUSBAR_H: f32 = 24.0;
pub const RAIL_W: f32 = srx_kit::DESKTOP_DEFAULT_RAIL_WIDTH_PX as f32;
pub const INSPECTOR_W: f32 = srx_kit::DESKTOP_DEFAULT_INSPECTOR_WIDTH_PX as f32;
pub const MACOS_TRAFFIC_LIGHT_INSET: f32 = 76.0;
pub const TERM_FONT_PX: f32 = 13.0;
pub const TERM_LINE_H: f32 = 18.0;
pub const TERM_CELL_W_APPROX: f32 = 7.8;

/// Converts an `srx-icons` [`Rgba8`] color into a GPUI [`Rgba`].
pub fn rgba8(c: Rgba8) -> Rgba {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: f32::from(c.a) / 255.0,
    }
}

/// Converts an `srx-icons` [`Rgba8`] color into a GPUI [`Hsla`].
pub fn hsla8(c: Rgba8) -> Hsla {
    rgba8(c).into()
}

/// Returns a copy of `c` with overridden alpha (`0..=255`).
pub fn with_alpha(c: Rgba8, alpha: u8) -> Rgba {
    rgba8(Rgba8 { a: alpha, ..c })
}

/// Resolves a real OS monospace family name (fixes `"ui-monospace"` proportional fallback).
pub fn resolve_mono_font(profile: &ResolvedFontProfile) -> SharedString {
    if profile.effective != DesktopFontProfile::SystemNative
        && !profile.mono_family.is_empty()
        && profile.mono_family != "ui-monospace"
    {
        return SharedString::from(profile.mono_family);
    }
    if cfg!(target_os = "macos") {
        SharedString::from("Menlo")
    } else if cfg!(target_os = "windows") {
        SharedString::from("Consolas")
    } else {
        SharedString::from("DejaVu Sans Mono")
    }
}

/// Resolves a strict single-cell monospace family for terminal grids.
///
/// Always selects `"Sharbh Mono Nerd Font Mono"` for both `SharbhNf` and `SharbhNfMono`
/// so Nerd glyphs never widen cell columns beyond `1 ch`.
pub fn resolve_terminal_mono_font(profile: &ResolvedFontProfile) -> SharedString {
    match profile.effective {
        DesktopFontProfile::SharbhNf | DesktopFontProfile::SharbhNfMono => {
            SharedString::from("Sharbh Mono Nerd Font Mono")
        }
        _ => resolve_mono_font(profile),
    }
}

/// Returns the sealed `Cedar` approval Safety Capsule style for the active theme.
pub fn cedar_capsule(spec: &ThemeSpec) -> SafetyCapsuleStyle {
    spec.safety().cedar
}

/// Returns the sealed `Cedar` approval Safety Capsule style for any [`ThemePalette`].
pub fn cedar_capsule_palette(palette: &ThemePalette) -> SafetyCapsuleStyle {
    palette.safety().cedar
}

/// Returns the sealed `TV Read-Only` Safety Capsule style for the active theme.
pub fn tv_capsule(spec: &ThemeSpec) -> SafetyCapsuleStyle {
    spec.safety().tv_readonly
}

/// Returns the sealed `TV Read-Only` Safety Capsule style for any [`ThemePalette`].
pub fn tv_capsule_palette(palette: &ThemePalette) -> SafetyCapsuleStyle {
    palette.safety().tv_readonly
}

/// Returns the contrast-checked border token for the active theme (`hc-*` uses `border_default`).
#[must_use]
pub const fn chrome_border(theme_id: ThemeId, chrome: &ChromeTokens) -> Rgba8 {
    if theme_id.is_high_contrast() {
        chrome.border_default
    } else {
        chrome.border_subtle
    }
}

/// Returns the contrast-checked border token for any [`ThemeRef`].
#[must_use]
pub const fn chrome_border_ref(theme_ref: ThemeRef, chrome: &ChromeTokens) -> Rgba8 {
    if theme_ref.is_high_contrast() {
        chrome.border_default
    } else {
        chrome.border_subtle
    }
}

/// Returns the outer border token for a pane (`focus_ring` when focused, else [`chrome_border`]).
#[must_use]
pub const fn pane_border(focused: bool, theme_id: ThemeId, chrome: &ChromeTokens) -> Rgba8 {
    if focused {
        chrome.focus_ring
    } else {
        chrome_border(theme_id, chrome)
    }
}

/// Fully transparent color for borderless tonal surface separation on non-HC themes.
pub const TRANSPARENT_RGBA8: Rgba8 = Rgba8 {
    r: 0,
    g: 0,
    b: 0,
    a: 0,
};

/// Returns the outer border token for a pane on any [`ThemeRef`].
#[must_use]
pub const fn pane_border_ref(focused: bool, theme_ref: ThemeRef, chrome: &ChromeTokens) -> Rgba8 {
    if focused {
        chrome.focus_ring
    } else {
        chrome_border_ref(theme_ref, chrome)
    }
}

/// Returns a structural divider color: `border_default` on high-contrast themes, transparent on tonal themes.
#[must_use]
pub const fn surface_divider_ref(theme_ref: ThemeRef, chrome: &ChromeTokens) -> Rgba8 {
    if theme_ref.is_high_contrast() {
        chrome.border_default
    } else {
        TRANSPARENT_RGBA8
    }
}

/// Returns a focus-stable pane border: `focus_ring` when focused, `border_default` on HC, else transparent.
#[must_use]
pub const fn surface_pane_border_ref(
    focused: bool,
    theme_ref: ThemeRef,
    chrome: &ChromeTokens,
) -> Rgba8 {
    if focused {
        chrome.focus_ring
    } else if theme_ref.is_high_contrast() {
        chrome.border_default
    } else {
        TRANSPARENT_RGBA8
    }
}

/// Returns a subtle floating overlay rim (`border_default` on HC, 7% luminance hairline on tonal themes).
#[must_use]
pub fn surface_overlay_hairline_ref(theme_ref: ThemeRef, chrome: &ChromeTokens) -> Rgba {
    if theme_ref.is_high_contrast() {
        rgba8(chrome.border_default)
    } else {
        with_alpha(chrome.fg_primary, 18)
    }
}

/// Returns a soft catch-light rim for raised surfaces (`border_default` on HC, faint alpha on tonal themes).
#[must_use]
pub fn surface_raised_rim_ref(focused: bool, theme_ref: ThemeRef, chrome: &ChromeTokens) -> Rgba {
    if theme_ref.is_high_contrast() {
        rgba8(chrome.border_default)
    } else if focused {
        with_alpha(chrome.fg_primary, 24)
    } else {
        with_alpha(chrome.fg_primary, 10)
    }
}

/// Returns `false` for true-black OLED themes (`shunya-dark`), which forbid elevation shadows.
#[must_use]
pub const fn allows_elevation_shadow(theme_id: ThemeId) -> bool {
    !theme_id.true_black_canvas()
}

/// Returns `false` for true-black OLED themes on any [`ThemeRef`].
#[must_use]
pub const fn allows_elevation_shadow_ref(theme_ref: ThemeRef) -> bool {
    !theme_ref.true_black_canvas()
}

/// Returns `true` only when both theme and active [`srx_kit::EffectIntent`] permit shadows.
#[must_use]
pub const fn allows_elevation_shadow_for_intent(
    theme_id: ThemeId,
    intent: srx_kit::EffectIntent,
) -> bool {
    allows_elevation_shadow(theme_id) && intent.shadow_enabled
}

/// Returns `true` only when both [`ThemeRef`] and active [`srx_kit::EffectIntent`] permit shadows.
#[must_use]
pub const fn allows_elevation_shadow_for_intent_ref(
    theme_ref: ThemeRef,
    intent: srx_kit::EffectIntent,
) -> bool {
    allows_elevation_shadow_ref(theme_ref) && intent.shadow_enabled
}

/// Computes Zone-1 overlay background fill with linear-light WCAG scrim clamping.
///
/// Stays strictly opaque outside verified `F4` blur or on high-contrast/OLED themes.
pub fn zone1_overlay_bg(
    theme_id: ThemeId,
    spec: &ThemeSpec,
    intent: srx_kit::EffectIntent,
) -> Rgba {
    let base = spec.chrome().bg_overlay;
    if !intent.blur_enabled || theme_id.is_high_contrast() || theme_id.true_black_canvas() {
        return rgba8(base);
    }
    let alpha_f = srx_icons::theme::zone1_scrim_alpha_min(spec, 4.5);
    let alpha_u8 = (alpha_f * 255.0).ceil().clamp(0.0, 255.0) as u8;
    with_alpha(base, alpha_u8)
}

/// Computes Zone-1 overlay background fill for any [`ThemePalette`].
pub fn zone1_overlay_bg_palette(palette: &ThemePalette, intent: srx_kit::EffectIntent) -> Rgba {
    let base = palette.chrome().bg_overlay;
    if !intent.blur_enabled || palette.is_high_contrast || palette.theme_ref.true_black_canvas() {
        return rgba8(base);
    }
    let alpha_f = srx_icons::community::zone1_scrim_alpha_min_palette(palette, 4.5);
    let alpha_u8 = (alpha_f * 255.0).ceil().clamp(0.0, 255.0) as u8;
    with_alpha(base, alpha_u8)
}

/// Highlights active Zone-1 popover frames in `F4 Layered` / `F5 Optical` without weakening `hc-*` borders.
#[must_use]
pub const fn zone1_accent_border(
    theme_id: ThemeId,
    chrome: &ChromeTokens,
    intent: srx_kit::EffectIntent,
) -> Rgba8 {
    if srx_kit::tier_capabilities(intent.profile).has_p3_material && !theme_id.is_high_contrast() {
        chrome.accent_primary
    } else {
        chrome_border(theme_id, chrome)
    }
}

/// Highlights active Zone-1 popover frames in `F4 Layered` / `F5 Optical` for any [`ThemeRef`].
#[must_use]
pub const fn zone1_accent_border_ref(
    theme_ref: ThemeRef,
    chrome: &ChromeTokens,
    intent: srx_kit::EffectIntent,
) -> Rgba8 {
    if srx_kit::tier_capabilities(intent.profile).has_p3_material && !theme_ref.is_high_contrast() {
        chrome.accent_primary
    } else {
        chrome_border_ref(theme_ref, chrome)
    }
}

/// Returns the concentric card corner radius for the active [`srx_kit::EffectIntent`].
#[must_use]
pub const fn morph_card_radius_px(intent: srx_kit::EffectIntent) -> f32 {
    srx_kit::morph_card_radius_px(intent.profile) as f32
}

/// Returns the interactive control/button/tray corner radius for the active [`srx_kit::EffectIntent`].
#[must_use]
pub const fn morph_control_radius_px(intent: srx_kit::EffectIntent) -> f32 {
    srx_kit::morph_control_radius_px(intent.profile) as f32
}

/// Returns the concentric inner corner radius (`3 px` inset from control radius) for the active [`srx_kit::EffectIntent`].
#[must_use]
pub const fn morph_inner_radius_px(intent: srx_kit::EffectIntent) -> f32 {
    srx_kit::morph_inner_radius_px(intent.profile) as f32
}

/// Returns the static status-chip corner radius for the active [`srx_kit::EffectIntent`].
#[must_use]
pub const fn morph_chip_radius_px(intent: srx_kit::EffectIntent) -> f32 {
    srx_kit::morph_badge_radius_px(intent.profile) as f32
}

/// Returns the full-pill corner radius for the active [`srx_kit::EffectIntent`].
#[must_use]
pub const fn morph_pill_radius_px(intent: srx_kit::EffectIntent) -> f32 {
    srx_kit::morph_pill_radius_px(intent.profile) as f32
}

/// Computes Zone-1 chrome bar background fill with linear-light WCAG scrim clamping.
///
/// Stays strictly opaque outside verified `F4` blur or on high-contrast/OLED themes.
pub fn morph_chrome_bg(theme_id: ThemeId, spec: &ThemeSpec, intent: srx_kit::EffectIntent) -> Rgba {
    let base = spec.chrome().bg_recessed;
    if !intent.blur_enabled || theme_id.is_high_contrast() || theme_id.true_black_canvas() {
        return rgba8(base);
    }
    let alpha_f = srx_icons::theme::zone1_scrim_alpha_min(spec, 4.5);
    let alpha_u8 = (alpha_f * 255.0).ceil().clamp(0.0, 255.0) as u8;
    with_alpha(base, alpha_u8)
}

/// Hard minimum opacity percentage for translucent desktop surfaces.
pub const MIN_TRANSLUCENT_SURFACE_OPACITY_PCT: u8 = 50;

fn surface_opacity_alpha_u8(chrome_opacity_effective_pct: u8) -> u8 {
    let clamped = chrome_opacity_effective_pct.clamp(MIN_TRANSLUCENT_SURFACE_OPACITY_PCT, 100);
    ((u16::from(clamped) * 255 + 50) / 100) as u8
}

/// Computes Zone-1 chrome bar background fill using explicit effective opacity.
pub fn morph_chrome_bg_palette_opacity(
    palette: &ThemePalette,
    intent: srx_kit::EffectIntent,
    chrome_opacity_effective_pct: u8,
) -> Rgba {
    let base = palette.chrome().bg_recessed;
    if !intent.blur_enabled
        || palette.is_high_contrast
        || palette.theme_ref.true_black_canvas()
        || chrome_opacity_effective_pct >= 100
    {
        return rgba8(base);
    }
    with_alpha(base, surface_opacity_alpha_u8(chrome_opacity_effective_pct))
}

/// Computes Zone-1 chrome bar background fill for any [`ThemePalette`] at default opacity (`80%`).
pub fn morph_chrome_bg_palette(palette: &ThemePalette, intent: srx_kit::EffectIntent) -> Rgba {
    morph_chrome_bg_palette_opacity(palette, intent, srx_kit::DEFAULT_CHROME_OPACITY_PCT)
}

fn translucent_surface_rgba(
    base: Rgba8,
    palette: &ThemePalette,
    intent: srx_kit::EffectIntent,
    chrome_opacity_effective_pct: u8,
) -> Rgba {
    if !intent.blur_enabled
        || palette.is_high_contrast
        || palette.theme_ref.true_black_canvas()
        || chrome_opacity_effective_pct >= 100
    {
        return rgba8(base);
    }
    with_alpha(base, surface_opacity_alpha_u8(chrome_opacity_effective_pct))
}

/// Computes translucent canvas background fill when compositor vibrancy is active.
pub fn morph_canvas_bg_palette(
    palette: &ThemePalette,
    intent: srx_kit::EffectIntent,
    chrome_opacity_effective_pct: u8,
) -> Rgba {
    translucent_surface_rgba(
        palette.chrome().bg_canvas,
        palette,
        intent,
        chrome_opacity_effective_pct,
    )
}

/// Computes translucent terminal background fill when compositor vibrancy is active.
pub fn morph_terminal_bg_palette(
    palette: &ThemePalette,
    intent: srx_kit::EffectIntent,
    chrome_opacity_effective_pct: u8,
) -> Rgba {
    translucent_surface_rgba(
        palette.ansi().terminal_bg,
        palette,
        intent,
        chrome_opacity_effective_pct,
    )
}

#[must_use]
pub const fn file_tint_color(tint: FileTint, syn: &SyntaxTokens) -> Rgba8 {
    match tint {
        FileTint::Keyword => syn.keyword,
        FileTint::KeywordControl => syn.keyword_control,
        FileTint::Function => syn.function,
        FileTint::TypeName => syn.type_name,
        FileTint::String => syn.string,
        FileTint::Number => syn.number,
        FileTint::Constant => syn.constant,
        FileTint::Comment => syn.comment,
        FileTint::Operator => syn.operator,
        FileTint::Property => syn.property,
        FileTint::Attribute => syn.attribute,
        FileTint::MacroCall => syn.macro_call,
        FileTint::Tag => syn.tag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::theme::spec_for;
    use srx_kit::EffectIntent;
    use srx_proto::FidelityProfile;

    fn intent_for(profile: FidelityProfile, blur_enabled: bool) -> EffectIntent {
        EffectIntent {
            profile,
            effect_mix_bps: profile.default_effect_mix_bps(),
            blur_enabled,
            shadow_enabled: false,
            motion_horizon_ms: 0,
            shader_pass: srx_kit::ShaderPassId::None,
            color_space: srx_kit::DisplayColorSpace::Srgb,
        }
    }

    #[test]
    fn morph_tokens_scale_radii_and_preserve_opaque_safety_floors() {
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Plain, false)),
            0.0
        );
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Solid, false)),
            4.0
        );
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Flat, false)),
            8.0
        );
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Balanced, false)),
            12.0
        );
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Layered, true)),
            14.0
        );
        assert_eq!(
            morph_card_radius_px(intent_for(FidelityProfile::Optical, true)),
            14.0
        );

        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Plain, false)),
            0.0
        );
        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Solid, false)),
            3.0
        );
        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Flat, false)),
            8.0
        );
        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Balanced, false)),
            10.0
        );
        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Layered, true)),
            10.0
        );
        assert_eq!(
            morph_control_radius_px(intent_for(FidelityProfile::Optical, true)),
            10.0
        );

        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Plain, false)),
            0.0
        );
        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Solid, false)),
            2.0
        );
        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Flat, false)),
            5.0
        );
        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Balanced, false)),
            7.0
        );
        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Layered, true)),
            7.0
        );
        assert_eq!(
            morph_inner_radius_px(intent_for(FidelityProfile::Optical, true)),
            7.0
        );

        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Plain, false)),
            0.0
        );
        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Solid, false)),
            2.0
        );
        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Flat, false)),
            4.0
        );
        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Balanced, false)),
            6.0
        );
        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Layered, true)),
            6.0
        );
        assert_eq!(
            morph_chip_radius_px(intent_for(FidelityProfile::Optical, true)),
            6.0
        );

        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Plain, false)),
            0.0
        );
        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Solid, false)),
            4.0
        );
        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Flat, false)),
            999.0
        );
        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Balanced, false)),
            999.0
        );
        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Layered, true)),
            999.0
        );
        assert_eq!(
            morph_pill_radius_px(intent_for(FidelityProfile::Optical, true)),
            999.0
        );
        let pill_c = pill_padding_metrics(UiDensity::Compact);
        let pill_n = pill_padding_metrics(UiDensity::Normal);
        let pill_f = pill_padding_metrics(UiDensity::Comfortable);
        assert!(pill_c.btn_px < pill_n.btn_px && pill_n.btn_px < pill_f.btn_px);
        assert!(pill_c.chip_px < pill_n.chip_px && pill_n.chip_px < pill_f.chip_px);

        let sharbh = spec_for(ThemeId::SharbhDark, false);
        let hc = spec_for(ThemeId::HcDark, false);
        let oled = spec_for(ThemeId::ShunyaDark, false);

        assert_eq!(
            morph_chrome_bg(
                ThemeId::SharbhDark,
                sharbh,
                intent_for(FidelityProfile::Balanced, false)
            )
            .a,
            1.0
        );
        assert_eq!(
            morph_chrome_bg(
                ThemeId::HcDark,
                hc,
                intent_for(FidelityProfile::Optical, true)
            )
            .a,
            1.0
        );
        assert_eq!(
            morph_chrome_bg(
                ThemeId::ShunyaDark,
                oled,
                intent_for(FidelityProfile::Optical, true)
            )
            .a,
            1.0
        );

        let expected_alpha = (srx_icons::theme::zone1_scrim_alpha_min(sharbh, 4.5) * 255.0)
            .ceil()
            .clamp(0.0, 255.0) as u8;
        let layered_bg = morph_chrome_bg(
            ThemeId::SharbhDark,
            sharbh,
            intent_for(FidelityProfile::Layered, true),
        );
        assert!((layered_bg.a - f32::from(expected_alpha) / 255.0).abs() < 1e-6);
    }

    #[test]
    fn pty_padding_insets_follow_density_metrics_and_capsule_stays_clamped() {
        let c = density_metrics(UiDensity::Compact);
        let n = density_metrics(UiDensity::Normal);
        let f = density_metrics(UiDensity::Comfortable);
        assert_eq!(pty_padding_insets_px(c), (4.0, 4.0, 12.0, 8.0));
        assert_eq!(pty_padding_insets_px(n), (8.0, 8.0, 20.0, 16.0));
        assert_eq!(pty_padding_insets_px(f), (16.0, 16.0, 36.0, 32.0));
        assert!(c.capsule_pad_px >= n.capsule_pad_px);
        assert!(c.capsule_gap_px >= n.capsule_gap_px);
        assert_eq!(TERM_FONT_PX, 13.0);
        assert_eq!(TERM_LINE_H, 18.0);
    }

    #[test]
    fn tonal_surface_border_helpers_keep_hc_and_focus_rings_while_clearing_resting_lines() {
        let dark = spec_for(ThemeId::SharbhDark, false).chrome();
        let light = spec_for(ThemeId::SharbhLight, false).chrome();
        let hc = spec_for(ThemeId::HcDark, false).chrome();

        assert_eq!(
            surface_divider_ref(ThemeRef::Builtin(ThemeId::SharbhDark), dark),
            TRANSPARENT_RGBA8
        );
        assert_eq!(
            surface_divider_ref(ThemeRef::Builtin(ThemeId::SharbhLight), light),
            TRANSPARENT_RGBA8
        );
        assert_eq!(
            surface_divider_ref(ThemeRef::Builtin(ThemeId::HcDark), hc),
            hc.border_default
        );
        assert_eq!(
            surface_pane_border_ref(false, ThemeRef::Builtin(ThemeId::SharbhDark), dark),
            TRANSPARENT_RGBA8
        );
        assert_eq!(
            surface_pane_border_ref(true, ThemeRef::Builtin(ThemeId::SharbhDark), dark),
            dark.focus_ring
        );
        assert_eq!(
            surface_pane_border_ref(false, ThemeRef::Builtin(ThemeId::HcDark), hc),
            hc.border_default
        );
        assert!(surface_overlay_hairline_ref(ThemeRef::Builtin(ThemeId::SharbhDark), dark).a < 0.1);
        assert_eq!(
            surface_overlay_hairline_ref(ThemeRef::Builtin(ThemeId::HcDark), hc).a,
            1.0
        );
    }

    #[test]
    fn terminal_mono_font_and_translucent_surfaces_follow_policy() {
        let nf = ResolvedFontProfile {
            effective: DesktopFontProfile::SharbhNf,
            mono_family: "Sharbh Mono Nerd Font",
            ..ResolvedFontProfile::default()
        };
        assert_eq!(
            resolve_terminal_mono_font(&nf).as_ref(),
            "Sharbh Mono Nerd Font Mono"
        );
        let nf_mono = ResolvedFontProfile {
            effective: DesktopFontProfile::SharbhNfMono,
            mono_family: "Sharbh Mono Nerd Font Mono",
            ..ResolvedFontProfile::default()
        };
        assert_eq!(
            resolve_terminal_mono_font(&nf_mono).as_ref(),
            "Sharbh Mono Nerd Font Mono"
        );

        let dark = srx_icons::community::palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let hc = srx_icons::community::palette_for(ThemeRef::Builtin(ThemeId::HcDark), false);
        let oled = srx_icons::community::palette_for(ThemeRef::Builtin(ThemeId::ShunyaDark), false);
        let blur = intent_for(FidelityProfile::Layered, true);
        let solid = intent_for(FidelityProfile::Balanced, false);

        let default_pct = srx_kit::DEFAULT_CHROME_OPACITY_PCT;
        assert_eq!(default_pct, 80);
        let canvas_80 = morph_canvas_bg_palette(&dark, blur, default_pct);
        let term_80 = morph_terminal_bg_palette(&dark, blur, default_pct);
        let chrome_80 = morph_chrome_bg_palette_opacity(&dark, blur, default_pct);
        assert_eq!((canvas_80.a * 255.0).round() as u8, 204);
        assert_eq!((term_80.a * 255.0).round() as u8, 204);
        assert_eq!((chrome_80.a * 255.0).round() as u8, 204);
        assert_eq!(
            (morph_canvas_bg_palette(&dark, blur, 30).a * 255.0).round() as u8,
            128
        );
        assert_eq!(morph_canvas_bg_palette(&dark, blur, 100).a, 1.0);
        assert_eq!(morph_terminal_bg_palette(&dark, blur, 100).a, 1.0);
        assert_eq!(morph_chrome_bg_palette_opacity(&dark, blur, 100).a, 1.0);
        assert_eq!(morph_canvas_bg_palette(&dark, solid, 80).a, 1.0);
        assert_eq!(morph_terminal_bg_palette(&dark, solid, 80).a, 1.0);
        assert_eq!(morph_canvas_bg_palette(&hc, blur, 80).a, 1.0);
        assert_eq!(morph_terminal_bg_palette(&hc, blur, 80).a, 1.0);
        assert_eq!(morph_canvas_bg_palette(&oled, blur, 80).a, 1.0);
        assert_eq!(morph_terminal_bg_palette(&oled, blur, 80).a, 1.0);
    }
}
