//! Generated static theme tables, 3-axis headless `ThemeResolver`, and ANSI
//! projection helpers (`brand/tokens.toml`, `brand/DESIGN.md`).
//!
//! Zero heap allocation for theme switching, zero filesystem I/O, and `wasm32`-clean.

use crate::palette::ColorToken;

mod generated {
    #![allow(dead_code, clippy::redundant_static_lifetimes)]
    include!("../../../brand/generated/tokens.rs");
}

pub use crate::community::{
    ALL_CATALOG, COMMUNITY_COUNT, COMMUNITY_FAMILY_COUNT, COMMUNITY_SCHEMA_SHA256, COMMUNITY_SEEDS,
    COMMUNITY_TABLE_BYTES, CVD_SEMANTIC_OVERLAY, CommunitySeed, CommunityThemeId,
    CvdSemanticOverlay, ResolvedThemeRef, ThemePalette, ThemeRef, palette_for,
};
pub use generated::{
    ANSI, AnsiColor, AnsiTokens, CHROME, ChromeColor, ChromeTokens, DIFF, DiffTokens, FAMILY_COUNT,
    MOTION, MotionSpec, OutputCapability, ResolveInput, ResolvedTheme, Rgba8, SAFETY_CAPSULE_COUNT,
    SAFETY_CAPSULES, SPECS, STATIC_TABLE_BYTES, SYNTAX, SafetyCapsuleSet, SafetyCapsuleStyle,
    SafetyCapsuleVariant, SyntaxTokens, THEME_COUNT, THEMES, TOKENS_SCHEMA_SHA256, ThemeFamily,
    ThemeId, ThemePolarity, ThemeResolver, ThemeSelection, ThemeSource, ThemeSpec, spec_for,
};

impl ThemeResolver {
    /// Resolves a `ThemeRef` across built-in (`22`) and community themes using 3-axis precedence.
    #[must_use]
    pub fn resolve_ref(input: ResolveInput<'_>) -> ResolvedThemeRef {
        crate::community::resolve_ref(input)
    }
}

/// Projects one canonical 10-variant `ColorToken` onto the active `ThemeSpec`.
pub const fn resolve_color_token(token: ColorToken, spec: &ThemeSpec) -> Rgba8 {
    let chrome = spec.chrome();
    match token {
        ColorToken::ObsidianSlate => chrome.bg_canvas,
        ColorToken::DeepVoid => chrome.bg_recessed,
        ColorToken::ForgedRust => chrome.accent_primary,
        ColorToken::MoltenAmber => chrome.status_warn,
        ColorToken::LuminousGold => chrome.focus_ring,
        ColorToken::CrimsonFury => chrome.status_fail,
        ColorToken::StormCobalt => chrome.status_info,
        ColorToken::EmeraldSeal => chrome.status_pass,
        ColorToken::SilverCrescent => chrome.fg_primary,
        ColorToken::MutedAsh => chrome.fg_muted,
    }
}

/// Resolves terminal output capability (Axis 3: `NO_COLOR`/`TERM=dumb` > `TrueColor` > `ANSI-256` > `ANSI-16`).
pub fn detect_output_capability(
    no_color: bool,
    term: Option<&str>,
    colorterm: Option<&str>,
) -> OutputCapability {
    if no_color || term.is_some_and(|t| t.trim().eq_ignore_ascii_case("dumb")) {
        return OutputCapability::NoColor;
    }
    if let Some(ct) = colorterm {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return OutputCapability::TrueColor;
        }
    }
    if let Some(t) = term
        && t.to_ascii_lowercase().contains("256color")
    {
        return OutputCapability::Ansi256;
    }
    OutputCapability::Ansi16
}

/// Formats one foreground ANSI SGR sequence, or empty string for `AnsiColor::Reset`.
pub fn format_ansi_fg(color: AnsiColor) -> String {
    match color {
        AnsiColor::Reset => String::new(),
        AnsiColor::Index16(n) => {
            if n < 8 {
                format!("\x1b[{}m", 30 + n)
            } else if n < 16 {
                format!("\x1b[{}m", 90 + (n - 8))
            } else {
                String::new()
            }
        }
        AnsiColor::Index256(n) => format!("\x1b[38;5;{n}m"),
        AnsiColor::TrueColor(c) => format!("\x1b[38;2;{};{};{}m", c.r, c.g, c.b),
    }
}

/// Strips ANSI CSI/OSC/DCS/ESC escape sequences, control characters, and Unicode Bidi controls.
fn sanitize_capsule_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            _ => {
                let invisible = matches!(
                    ch,
                    '\u{200B}'..='\u{200D}'
                        | '\u{2060}'
                        | '\u{FEFF}'
                        | '\u{E0000}'..='\u{E007F}'
                );
                if !ch.is_control() && !crate::repo_icon::is_bidi_control(ch) && !invisible {
                    out.push(ch);
                }
            }
        }
    }
    out
}

/// Formats a terminal Safety Capsule line with bracketed marker and glyph silhouette (`INV-SURF-13`).
///
/// Emits zero `\x1b[` SGR sequences under `OutputCapability::NoColor`.
pub fn format_safety_capsule_line(
    marker: &str,
    glyph: &str,
    message: &str,
    fg: AnsiColor,
    cap: OutputCapability,
) -> String {
    let marker = sanitize_capsule_text(marker);
    let glyph = sanitize_capsule_text(glyph);
    let message = sanitize_capsule_text(message);
    if cap == OutputCapability::NoColor {
        return format!("[{marker}] {glyph} {message}");
    }
    let sgr = format_ansi_fg(fg);
    if sgr.is_empty() {
        format!("\x1b[1m[{marker}] {glyph}\x1b[0m {message}")
    } else {
        format!("\x1b[1m{sgr}[{marker}] {glyph}\x1b[0m {message}")
    }
}

/// Converts a generated `Rgba8` color into an opaque [`crate::palette::Rgb`] triplet.
pub const fn rgba8_to_rgb(c: Rgba8) -> crate::palette::Rgb {
    crate::palette::Rgb::new(c.r, c.g, c.b)
}

/// Exact combined static `.rodata` size in bytes of the materialized 22-theme tables.
pub const fn static_table_bytes() -> usize {
    STATIC_TABLE_BYTES
}

/// Alpha floor at or above which translucent Zone-1 scrims snap to fully opaque (`1.0`).
pub const ZONE1_SCRIM_OPAQUE_SNAP: f64 = 0.92;

fn srgb_channel_to_linear(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.040_45 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_to_luminance(rgb: [f64; 3]) -> f64 {
    0.212_6 * rgb[0] + 0.715_2 * rgb[1] + 0.072_2 * rgb[2]
}

fn contrast_ratio_lum(l1: f64, l2: f64) -> f64 {
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

pub(crate) fn solve_scrim_alpha_min_rgb(fg: Rgba8, pane: Rgba8, target_contrast: f64) -> f64 {
    if !target_contrast.is_finite() || target_contrast <= 0.0 {
        return 1.0;
    }
    let fg_lum = linear_to_luminance([
        srgb_channel_to_linear(fg.r),
        srgb_channel_to_linear(fg.g),
        srgb_channel_to_linear(fg.b),
    ]);
    let pane_lin = [
        srgb_channel_to_linear(pane.r),
        srgb_channel_to_linear(pane.g),
        srgb_channel_to_linear(pane.b),
    ];
    let backdrops = [[0.0, 0.0, 0.0], [1.0, 1.0, 1.0]];
    for step in 0..=100u32 {
        let alpha = f64::from(step) / 100.0;
        let inv = 1.0 - alpha;
        let meets_all = backdrops.iter().all(|bg| {
            let mixed = [
                pane_lin[0] * alpha + bg[0] * inv,
                pane_lin[1] * alpha + bg[1] * inv,
                pane_lin[2] * alpha + bg[2] * inv,
            ];
            let bg_lum = linear_to_luminance(mixed);
            contrast_ratio_lum(fg_lum, bg_lum) >= target_contrast
        });
        if meets_all {
            return if alpha >= ZONE1_SCRIM_OPAQUE_SNAP {
                1.0
            } else {
                alpha
            };
        }
    }
    1.0
}

/// Computes the minimum linear-light Zone-1 scrim alpha guaranteeing `target_contrast`
/// against both `#000000` and `#FFFFFF` backdrops (`design/morph.md`).
pub fn zone1_scrim_alpha_min(spec: &ThemeSpec, target_contrast: f64) -> f64 {
    if matches!(
        spec.id,
        ThemeId::HcDark | ThemeId::HcLight | ThemeId::ShunyaDark
    ) {
        return 1.0;
    }
    let chrome = spec.chrome();
    solve_scrim_alpha_min_rgb(chrome.fg_primary, chrome.bg_elevated, target_contrast)
}

#[cfg(test)]
mod zone1_scrim_tests {
    use super::*;

    #[test]
    fn hc_and_shunya_dark_always_snap_opaque() {
        for id in [ThemeId::HcDark, ThemeId::HcLight, ThemeId::ShunyaDark] {
            let spec = spec_for(id, false);
            assert_eq!(zone1_scrim_alpha_min(spec, 4.5), 1.0);
            assert_eq!(zone1_scrim_alpha_min(spec, 7.0), 1.0);
        }
    }

    #[test]
    fn dark_pane_over_white_matches_linear_light_floor_and_snap() {
        let white = Rgba8::rgba(255, 255, 255, 255);
        let pane = Rgba8::rgba(0x0A, 0x0C, 0x10, 255);
        let a70 = solve_scrim_alpha_min_rgb(white, pane, 7.0);
        assert!(
            (a70 - 0.91).abs() < 1e-9,
            "expected 0.91 at 7.0:1, got {a70}"
        );
        let a80 = solve_scrim_alpha_min_rgb(white, pane, 8.0);
        assert_eq!(a80, 1.0);
    }

    #[test]
    fn all_themes_return_bounded_finite_scrim_alpha() {
        for id in ThemeId::ALL {
            let spec = spec_for(id, false);
            for target in [4.5, 7.0] {
                let a = zone1_scrim_alpha_min(spec, target);
                assert!(
                    a.is_finite() && (0.0..=1.0).contains(&a),
                    "invalid alpha {a} for {} at {target}",
                    id.slug()
                );
            }
        }
    }

    #[test]
    fn non_positive_or_non_finite_scrim_target_fails_closed_opaque() {
        let spec = spec_for(ThemeId::SharbhDark, false);
        for bad in [0.0, -4.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(zone1_scrim_alpha_min(spec, bad), 1.0);
        }
    }

    #[test]
    fn safety_capsule_strips_zero_width_and_unicode_tag_invisibles() {
        let line = format_safety_capsule_line(
            "HIGH\u{200B}",
            "!\u{FEFF}",
            "msg\u{2060}\u{E0001}ok",
            AnsiColor::Reset,
            OutputCapability::NoColor,
        );
        assert_eq!(line, "[HIGH] ! msgok");
    }
}
