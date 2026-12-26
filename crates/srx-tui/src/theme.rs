//! Theme projection helpers mapping `srx-icons::theme` onto Ratatui styles.
//!
//! Enforces the 3-axis terminal capability ladder (`NoColor` > `TrueColor` > `Ansi256` > `Ansi16`)
//! and guarantees zero chromatic overrides under `NO_COLOR` or `TERM=dumb`.

use crate::TuiError;
use ratatui::style::{Color, Modifier, Style};
use serde::{Deserialize, Serialize};
use srx_icons::IconMode;
use srx_icons::theme::{
    AnsiColor, AnsiTokens, OutputCapability, ResolveInput, ResolvedTheme, Rgba8, ThemeResolver,
    ThemeSpec, detect_output_capability,
};
use srx_kernel::parse_style_config_layers;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::PathBuf;

/// Maximum accepted byte length for user style config (`config.toml`).
const MAX_USER_CONFIG_BYTES: u64 = 64 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

/// Maximum accepted byte length for a data-only JSON theme document (`FF-064`).
pub const MAX_THEME_JSON_BYTES: usize = 65_536;

/// Minimum required WCAG 2.1 contrast ratio for foreground/background text pairs.
pub const MIN_THEME_CONTRAST_RATIO: f64 = 4.5;

/// Canonical count of built-in WCAG-validated data-only JSON themes (`22` Trinity + `40` OSS = `62`).
pub const BUILTIN_JSON_THEME_COUNT: usize =
    srx_icons::theme::THEME_COUNT + srx_icons::community::COMMUNITY_COUNT;

fn format_hex_rgb(c: Rgba8) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r, c.g, c.b)
}

/// Returns all built-in JSON theme slugs (`62` themes, `>= 33` per `FF-064`).
pub fn builtin_json_theme_slugs() -> Vec<&'static str> {
    srx_icons::community::ThemeRef::all_catalog()
        .iter()
        .map(|t| t.slug())
        .collect()
}

/// Builds and strictly validates one built-in JSON theme document by slug (`FF-064`).
pub fn builtin_json_theme(slug: &str) -> Result<ThemeSchemaDocument, TuiError> {
    let Some(theme_ref) = srx_icons::community::ThemeRef::from_slug(slug) else {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("unknown built-in theme slug `{slug}`"),
        });
    };
    let palette = srx_icons::community::palette_for(theme_ref, false);
    let chrome = palette.chrome();
    let name = match theme_ref {
        srx_icons::community::ThemeRef::Builtin(id) => id.slug().to_owned(),
        srx_icons::community::ThemeRef::Community(id) => id.display_name().to_owned(),
    };
    let doc = ThemeSchemaDocument {
        schema_version: 1,
        slug: theme_ref.slug().to_owned(),
        name,
        is_dark: palette.is_dark(),
        cvd_safe: true,
        colors: ThemeSchemaColors {
            bg: format_hex_rgb(chrome.bg_canvas),
            fg: format_hex_rgb(chrome.fg_primary),
            accent: format_hex_rgb(chrome.accent_primary),
            border: format_hex_rgb(chrome.border_default),
            status_pass: format_hex_rgb(chrome.status_pass),
            status_warn: format_hex_rgb(chrome.status_warn),
            status_fail: format_hex_rgb(chrome.status_fail),
        },
    };
    let json = serde_json::to_string(&doc).map_err(|e| TuiError::InvalidThemeSchema {
        detail: e.to_string(),
    })?;
    validate_theme_json(&json)
}

/// Builds and strictly validates all `62` built-in JSON themes (`FF-064`).
pub fn all_builtin_json_themes() -> Result<Vec<ThemeSchemaDocument>, TuiError> {
    srx_icons::community::ThemeRef::all_catalog()
        .iter()
        .map(|t| builtin_json_theme(t.slug()))
        .collect()
}

/// Strict `#RRGGBB` palette section for data-only JSON themes (`FF-064`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeSchemaColors {
    pub bg: String,
    pub fg: String,
    pub accent: String,
    pub border: String,
    pub status_pass: String,
    pub status_warn: String,
    pub status_fail: String,
}

/// Strict data-only JSON theme schema with zero executable script fields (`FF-064`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeSchemaDocument {
    pub schema_version: u32,
    pub slug: String,
    pub name: String,
    pub is_dark: bool,
    pub cvd_safe: bool,
    pub colors: ThemeSchemaColors,
}

pub(crate) fn parse_hex_rgb(raw: &str) -> Result<Rgba8, TuiError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(u8::is_ascii_hexdigit) {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("color `{raw}` must use #RRGGBB format"),
        });
    }
    let r = u8::from_str_radix(&raw[1..3], 16).map_err(|e| TuiError::InvalidThemeSchema {
        detail: format!("invalid red channel in `{raw}`: {e}"),
    })?;
    let g = u8::from_str_radix(&raw[3..5], 16).map_err(|e| TuiError::InvalidThemeSchema {
        detail: format!("invalid green channel in `{raw}`: {e}"),
    })?;
    let b = u8::from_str_radix(&raw[5..7], 16).map_err(|e| TuiError::InvalidThemeSchema {
        detail: format!("invalid blue channel in `{raw}`: {e}"),
    })?;
    Ok(Rgba8 { r, g, b, a: 255 })
}

fn srgb_channel_luminance(channel: u8) -> f64 {
    let s = f64::from(channel) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes the WCAG 2.1 contrast ratio (`1.0..=21.0`) between two RGB colors.
pub fn wcag_contrast_ratio(a: Rgba8, b: Rgba8) -> f64 {
    let lum = |c: Rgba8| {
        0.2126 * srgb_channel_luminance(c.r)
            + 0.7152 * srgb_channel_luminance(c.g)
            + 0.0722 * srgb_channel_luminance(c.b)
    };
    let l1 = lum(a);
    let l2 = lum(b);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Validates a strict data-only JSON theme document with zero script fields and WCAG `>= 4.5:1`.
pub fn validate_theme_json(raw: &str) -> Result<ThemeSchemaDocument, TuiError> {
    if raw.len() > MAX_THEME_JSON_BYTES {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("theme JSON exceeds {MAX_THEME_JSON_BYTES} bytes"),
        });
    }
    let doc: ThemeSchemaDocument =
        serde_json::from_str(raw).map_err(|e| TuiError::InvalidThemeSchema {
            detail: format!("JSON rejected by strict schema: {e}"),
        })?;
    if doc.schema_version != 1 {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("unsupported schema_version {}", doc.schema_version),
        });
    }
    let slug_ok = !doc.slug.is_empty()
        && doc.slug.len() <= 32
        && !doc.slug.starts_with('-')
        && !doc.slug.ends_with('-')
        && doc
            .slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !slug_ok {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("invalid theme slug `{}`", doc.slug),
        });
    }
    if doc.name.trim().is_empty()
        || doc.name.chars().count() > 64
        || doc
            .name
            .chars()
            .any(|c| c.is_control() || crate::app::is_bidi_control(c))
    {
        return Err(TuiError::InvalidThemeSchema {
            detail: "theme name must be non-empty single-line text (max 64 chars)".to_owned(),
        });
    }
    let bg = parse_hex_rgb(&doc.colors.bg)?;
    let fg = parse_hex_rgb(&doc.colors.fg)?;
    let _ = parse_hex_rgb(&doc.colors.accent)?;
    let _ = parse_hex_rgb(&doc.colors.border)?;
    let _ = parse_hex_rgb(&doc.colors.status_pass)?;
    let _ = parse_hex_rgb(&doc.colors.status_warn)?;
    let _ = parse_hex_rgb(&doc.colors.status_fail)?;

    let ratio = wcag_contrast_ratio(fg, bg);
    if ratio < MIN_THEME_CONTRAST_RATIO {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!(
                "fg/bg contrast ratio {ratio:.2} is below minimum {MIN_THEME_CONTRAST_RATIO:.1}"
            ),
        });
    }
    Ok(doc)
}

/// Converts a projected [`AnsiColor`] to a Ratatui [`Color`].
pub const fn ansi_to_ratatui(color: AnsiColor) -> Color {
    match color {
        AnsiColor::Reset => Color::Reset,
        AnsiColor::Index16(n) | AnsiColor::Index256(n) => Color::Indexed(n),
        AnsiColor::TrueColor(c) => Color::Rgb(c.r, c.g, c.b),
    }
}

/// Projects a semantic role onto the active [`OutputCapability`] and converts it to Ratatui [`Color`].
pub const fn project_color(role_idx: i8, rgb: Rgba8, idx256: u8, cap: OutputCapability) -> Color {
    ansi_to_ratatui(AnsiTokens::project_role(role_idx, rgb, idx256, cap))
}

/// Looks up the precomputed ANSI-256 index for a signed ANSI-16 role index.
pub const fn idx256_for_role(spec: &ThemeSpec, role_idx: i8) -> u8 {
    if role_idx >= 0 && (role_idx as usize) < spec.ansi().palette256_indices.len() {
        spec.ansi().palette256_indices[role_idx as usize]
    } else {
        0
    }
}

/// Looks up the precomputed ANSI-256 index for a signed role index on any [`srx_icons::community::ThemePalette`].
pub const fn idx256_for_palette_role(
    palette: &srx_icons::community::ThemePalette,
    role_idx: i8,
) -> u8 {
    if role_idx >= 0 && (role_idx as usize) < palette.ansi().palette256_indices.len() {
        palette.ansi().palette256_indices[role_idx as usize]
    } else {
        0
    }
}

/// Default xterm RGB values for the 16 base ANSI colors.
const XTERM_16_RGB: [(u8, u8, u8); 16] = [
    (0, 0, 0),
    (205, 0, 0),
    (0, 205, 0),
    (205, 205, 0),
    (0, 0, 238),
    (205, 0, 205),
    (0, 205, 205),
    (229, 229, 229),
    (127, 127, 127),
    (255, 0, 0),
    (0, 255, 0),
    (255, 255, 0),
    (92, 92, 255),
    (255, 0, 255),
    (0, 255, 255),
    (255, 255, 255),
];

/// Channel levels of the xterm `6x6x6` color cube (indices `16..=231`).
const XTERM_CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

fn rgb_distance(a: (u8, u8, u8), b: (u8, u8, u8)) -> u32 {
    let d = |x: u8, y: u8| u32::from(x.abs_diff(y)).pow(2);
    d(a.0, b.0) + d(a.1, b.1) + d(a.2, b.2)
}

fn nearest_cube_level(v: u8) -> usize {
    let mut best = 0;
    for (idx, level) in XTERM_CUBE_LEVELS.iter().enumerate() {
        if level.abs_diff(v) < XTERM_CUBE_LEVELS[best].abs_diff(v) {
            best = idx;
        }
    }
    best
}

/// Returns the nearest xterm-256 index (color cube or gray ramp) for `rgb`.
fn nearest_ansi256(rgb: (u8, u8, u8)) -> u8 {
    let (ri, gi, bi) = (
        nearest_cube_level(rgb.0),
        nearest_cube_level(rgb.1),
        nearest_cube_level(rgb.2),
    );
    let cube_rgb = (
        XTERM_CUBE_LEVELS[ri],
        XTERM_CUBE_LEVELS[gi],
        XTERM_CUBE_LEVELS[bi],
    );
    let cube_idx = 16 + 36 * ri + 6 * gi + bi;
    let avg = (u16::from(rgb.0) + u16::from(rgb.1) + u16::from(rgb.2)) / 3;
    let gray_step = avg.saturating_sub(3).min(237) / 10;
    let gray_level = (8 + 10 * gray_step) as u8;
    let gray_idx = 232 + usize::from(gray_step);
    let best =
        if rgb_distance(rgb, (gray_level, gray_level, gray_level)) < rgb_distance(rgb, cube_rgb) {
            gray_idx
        } else {
            cube_idx
        };
    u8::try_from(best).unwrap_or(15)
}

/// Returns the nearest base ANSI-16 index for `rgb`.
fn nearest_ansi16(rgb: (u8, u8, u8)) -> u8 {
    let mut best = 0usize;
    for (idx, base) in XTERM_16_RGB.iter().enumerate() {
        if rgb_distance(rgb, *base) < rgb_distance(rgb, XTERM_16_RGB[best]) {
            best = idx;
        }
    }
    u8::try_from(best).unwrap_or(15)
}

/// Projects a raw RGB swatch onto the active [`OutputCapability`].
///
/// Returns `None` under [`OutputCapability::NoColor`]. `Ansi16` and `Ansi256` get the nearest
/// indexed color, so no `Color::Rgb` reaches a terminal without true color.
pub fn project_rgb(rgb: (u8, u8, u8), cap: OutputCapability) -> Option<Color> {
    match cap {
        OutputCapability::NoColor => None,
        OutputCapability::Ansi16 => Some(Color::Indexed(nearest_ansi16(rgb))),
        OutputCapability::Ansi256 => Some(Color::Indexed(nearest_ansi256(rgb))),
        OutputCapability::TrueColor => Some(Color::Rgb(rgb.0, rgb.1, rgb.2)),
    }
}

/// Returns a foreground [`Style`], or [`Style::default`] under [`OutputCapability::NoColor`].
pub fn fg_style(role_idx: i8, rgb: Rgba8, idx256: u8, cap: OutputCapability) -> Style {
    if cap == OutputCapability::NoColor {
        Style::default()
    } else {
        Style::default().fg(project_color(role_idx, rgb, idx256, cap))
    }
}

/// Returns the Safety Capsule modal border style.
///
/// Emits only [`Modifier::BOLD`] under [`OutputCapability::NoColor`].
pub fn safety_border_style(spec: &ThemeSpec, cap: OutputCapability) -> Style {
    if cap == OutputCapability::NoColor {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        let role = spec.ansi().role_warn;
        Style::default()
            .fg(project_color(
                role,
                spec.safety().cedar.border(),
                idx256_for_role(spec, role),
                cap,
            ))
            .add_modifier(Modifier::BOLD)
    }
}

/// Returns the Safety Capsule modal border style for any [`srx_icons::community::ThemePalette`].
///
/// Emits only [`Modifier::BOLD`] under [`OutputCapability::NoColor`].
pub fn safety_border_style_for_palette(
    palette: &srx_icons::community::ThemePalette,
    cap: OutputCapability,
) -> Style {
    if cap == OutputCapability::NoColor {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        let role = palette.ansi().role_warn;
        Style::default()
            .fg(project_color(
                role,
                palette.safety().cedar.border(),
                idx256_for_palette_role(palette, role),
                cap,
            ))
            .add_modifier(Modifier::BOLD)
    }
}

/// Returns the Safety Capsule badge style for critical and non-critical markers.
///
/// Emits only [`Modifier::BOLD`] and [`Modifier::REVERSED`] under [`OutputCapability::NoColor`].
pub fn safety_badge_style(spec: &ThemeSpec, critical: bool, cap: OutputCapability) -> Style {
    if cap == OutputCapability::NoColor {
        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        let (role, rgb) = if critical {
            (spec.ansi().role_fail, spec.safety().cedar_non_reversible)
        } else {
            (spec.ansi().role_pass, spec.safety().cedar_allow)
        };
        Style::default()
            .fg(project_color(role, rgb, idx256_for_role(spec, role), cap))
            .add_modifier(Modifier::BOLD)
    }
}

/// Returns the Safety Capsule badge style for any [`srx_icons::community::ThemePalette`].
///
/// Emits only [`Modifier::BOLD`] and [`Modifier::REVERSED`] under [`OutputCapability::NoColor`].
pub fn safety_badge_style_for_palette(
    palette: &srx_icons::community::ThemePalette,
    critical: bool,
    cap: OutputCapability,
) -> Style {
    if cap == OutputCapability::NoColor {
        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        let (role, rgb) = if critical {
            (
                palette.ansi().role_fail,
                palette.safety().cedar_non_reversible,
            )
        } else {
            (palette.ansi().role_pass, palette.safety().cedar_allow)
        };
        Style::default()
            .fg(project_color(
                role,
                rgb,
                idx256_for_palette_role(palette, role),
                cap,
            ))
            .add_modifier(Modifier::BOLD)
    }
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

fn read_user_config_bounded(path: &std::path::Path) -> Option<String> {
    let pre = fs::symlink_metadata(path).ok()?;
    if pre.file_type().is_symlink()
        || !pre.file_type().is_file()
        || pre.len() > MAX_USER_CONFIG_BYTES
    {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().read(true).open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_USER_CONFIG_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_USER_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_USER_CONFIG_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Resolves theme, terminal output capability, icon mode, and configured font profile slug.
pub fn detect_runtime_theme_with_options(
    cli_theme: Option<&str>,
    cli_cvd_safe: Option<bool>,
    ascii_icons: bool,
    cli_nerd_font: bool,
) -> (ResolvedTheme, OutputCapability, IconMode, String) {
    let no_color = env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let term = env::var("TERM").ok();
    let colorterm = env::var("COLORTERM").ok();
    let env_srx_theme = env::var("SRX_THEME").ok().filter(|s| !s.is_empty());
    let user_raw = user_config_path().and_then(|p| read_user_config_bounded(&p));
    let style_cfg = parse_style_config_layers(None, user_raw.as_deref(), None);

    let output_cap = detect_output_capability(no_color, term.as_deref(), colorterm.as_deref());
    let icon_mode = IconMode::resolve(
        ascii_icons,
        term.as_deref(),
        no_color,
        cli_nerd_font || style_cfg.nerd_font_opt_in,
    );
    let resolved = ThemeResolver::resolve(ResolveInput {
        org_mdm_locked: style_cfg.org_mdm_locked.as_deref(),
        org_mdm_locked_cvd_safe: style_cfg.org_mdm_locked_cvd_safe,
        org_mdm_locked_auto_hc: style_cfg.org_mdm_locked_auto_hc,
        auto_hc: style_cfg.auto_hc,
        cli_theme,
        env_srx_theme: env_srx_theme.as_deref(),
        user_global: style_cfg.user_global_theme.as_deref(),
        org_mdm_default: style_cfg.org_mdm_default.as_deref(),
        os_prefers_dark: Some(true),
        explicit_cvd_safe: cli_cvd_safe.or(style_cfg.user_cvd_safe),
        ..ResolveInput::default()
    });
    (resolved, output_cap, icon_mode, style_cfg.font_profile)
}

/// Resolves theme, terminal output capability, and icon mode from CLI flags, user config, and environment.
pub fn detect_runtime_theme(
    cli_theme: Option<&str>,
    cli_cvd_safe: Option<bool>,
    ascii_icons: bool,
) -> (ResolvedTheme, OutputCapability, IconMode) {
    let (resolved, output_cap, icon_mode, _) =
        detect_runtime_theme_with_options(cli_theme, cli_cvd_safe, ascii_icons, false);
    (resolved, output_cap, icon_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_rgb_maps_swatches_to_indexed_colors_below_true_color() {
        assert_eq!(project_rgb((1, 2, 3), OutputCapability::NoColor), None);
        assert_eq!(
            project_rgb((1, 2, 3), OutputCapability::TrueColor),
            Some(Color::Rgb(1, 2, 3))
        );
        assert_eq!(
            project_rgb((255, 0, 0), OutputCapability::Ansi16),
            Some(Color::Indexed(9))
        );
        assert_eq!(
            project_rgb((0, 0, 0), OutputCapability::Ansi16),
            Some(Color::Indexed(0))
        );
        assert_eq!(
            project_rgb((255, 0, 0), OutputCapability::Ansi256),
            Some(Color::Indexed(196))
        );
        assert_eq!(
            project_rgb((128, 128, 128), OutputCapability::Ansi256),
            Some(Color::Indexed(244))
        );
        assert_eq!(
            project_rgb((13, 17, 23), OutputCapability::Ansi256),
            Some(Color::Indexed(233))
        );
    }
}
