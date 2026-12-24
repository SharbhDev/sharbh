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

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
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
const UNIX_O_NONBLOCK: i32 = 0;

/// Maximum accepted byte length for a data-only JSON theme document (`FF-064`).
pub const MAX_THEME_JSON_BYTES: usize = 65_536;

/// Minimum required WCAG 2.1 contrast ratio for foreground/background text pairs.
pub const MIN_THEME_CONTRAST_RATIO: f64 = 4.5;

/// Canonical count of built-in WCAG-validated data-only JSON themes (`FF-064`, `>= 33`).
pub const BUILTIN_JSON_THEME_COUNT: usize = 36;

type BuiltinThemeTuple = (
    &'static str,
    &'static str,
    bool,
    bool,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

/// Built-in data-only JSON theme definitions `(slug, name, is_dark, cvd_safe, bg, fg, accent, border, pass, warn, fail)`.
const BUILTIN_JSON_THEME_TUPLES: [BuiltinThemeTuple; BUILTIN_JSON_THEME_COUNT] = [
    (
        "sharbh-dark",
        "Sharbh Dark",
        true,
        true,
        "#0b1016",
        "#e6edf3",
        "#e8842a",
        "#30363d",
        "#3fb950",
        "#d29922",
        "#f85149",
    ),
    (
        "sharbh-light",
        "Sharbh Light",
        false,
        true,
        "#f6f8fa",
        "#1f2328",
        "#b35300",
        "#d0d7de",
        "#1a7f37",
        "#9a6700",
        "#cf222e",
    ),
    (
        "hc-dark",
        "High Contrast Dark",
        true,
        true,
        "#000000",
        "#ffffff",
        "#ffb454",
        "#ffffff",
        "#4ee44e",
        "#ffd700",
        "#ff5555",
    ),
    (
        "hc-light",
        "High Contrast Light",
        false,
        true,
        "#ffffff",
        "#000000",
        "#7a2e00",
        "#000000",
        "#006100",
        "#7a5200",
        "#a40000",
    ),
    (
        "oled-night",
        "OLED Night",
        true,
        true,
        "#000000",
        "#e2e8f0",
        "#f59e0b",
        "#27272a",
        "#34d399",
        "#fbbf24",
        "#f87171",
    ),
    (
        "parchment",
        "Parchment",
        false,
        true,
        "#f5efe6",
        "#2c241b",
        "#8c4a12",
        "#c8bca8",
        "#2d6a3e",
        "#8f5f00",
        "#a62b2b",
    ),
    (
        "twilight", "Twilight", true, true, "#1b1d2b", "#d9e0f5", "#f0a04b", "#3d4261", "#68c796",
        "#e5b567", "#e06c75",
    ),
    (
        "aranya-dark",
        "Aranya Dark",
        true,
        true,
        "#0f1712",
        "#dce8df",
        "#5ec28f",
        "#2f4739",
        "#5ec28f",
        "#d9b44a",
        "#e06c75",
    ),
    (
        "aranya-light",
        "Aranya Light",
        false,
        true,
        "#f2f7f3",
        "#18291f",
        "#1d6f46",
        "#b8cfc0",
        "#1d6f46",
        "#8a6200",
        "#a82d2d",
    ),
    (
        "nalanda-dark",
        "Nalanda Dark",
        true,
        true,
        "#14121d",
        "#e7e2f4",
        "#b497ff",
        "#3f3857",
        "#69c79b",
        "#e0b354",
        "#ec6d78",
    ),
    (
        "nalanda-light",
        "Nalanda Light",
        false,
        true,
        "#f7f4fb",
        "#231c35",
        "#5a32b8",
        "#ccc3de",
        "#1c744c",
        "#8a5c00",
        "#a62333",
    ),
    (
        "patra-dark",
        "Patra Dark",
        true,
        true,
        "#181410",
        "#efe5d8",
        "#d9924c",
        "#4b3e30",
        "#68ba83",
        "#e0a943",
        "#e36962",
    ),
    (
        "patra-light",
        "Patra Light",
        false,
        true,
        "#faf6ef",
        "#2b2116",
        "#8f4f0e",
        "#d2c6b6",
        "#1d6e3a",
        "#8a5d00",
        "#a82424",
    ),
    (
        "prangri-dark",
        "Prangri Dark",
        true,
        true,
        "#0e151d",
        "#ddeaf6",
        "#58a6ff",
        "#2e4157",
        "#56c28f",
        "#e3b341",
        "#f47067",
    ),
    (
        "prangri-light",
        "Prangri Light",
        false,
        true,
        "#f3f7fc",
        "#142230",
        "#1358a8",
        "#bac9d9",
        "#186b42",
        "#8a5b00",
        "#a82626",
    ),
    (
        "sandhya-dark",
        "Sandhya Dark",
        true,
        true,
        "#1d1216",
        "#f5e1e6",
        "#f28b82",
        "#4f323b",
        "#6cc495",
        "#e6b85a",
        "#f26d6d",
    ),
    (
        "sandhya-light",
        "Sandhya Light",
        false,
        true,
        "#fcf4f5",
        "#321820",
        "#a3333d",
        "#dcc0c5",
        "#1c6e42",
        "#8a5b00",
        "#a11e2b",
    ),
    (
        "shulni-dark",
        "Shulni Dark",
        true,
        true,
        "#111618",
        "#e1ecee",
        "#4fc3c3",
        "#324449",
        "#5cc294",
        "#deb44e",
        "#e56e6e",
    ),
    (
        "shulni-light",
        "Shulni Light",
        false,
        true,
        "#f2f8f8",
        "#17272a",
        "#0d6b6b",
        "#b8cdd0",
        "#1a6f45",
        "#8a5d00",
        "#a82424",
    ),
    (
        "shunya-dark",
        "Shunya Dark",
        true,
        true,
        "#101012",
        "#ededf0",
        "#a1a1aa",
        "#3f3f46",
        "#59c18a",
        "#dcb24c",
        "#e46c6c",
    ),
    (
        "shunya-light",
        "Shunya Light",
        false,
        true,
        "#fafafa",
        "#18181b",
        "#3f3f46",
        "#d4d4d8",
        "#1b6b42",
        "#855800",
        "#9f2222",
    ),
    (
        "sutra-dark",
        "Sutra Dark",
        true,
        true,
        "#14161b",
        "#e5e8ef",
        "#81a1c1",
        "#3b4252",
        "#6ec297",
        "#e2b85f",
        "#df6e76",
    ),
    (
        "sutra-light",
        "Sutra Light",
        false,
        true,
        "#f4f6f9",
        "#1d2430",
        "#305880",
        "#c3cad6",
        "#1e6e46",
        "#875c00",
        "#a3262e",
    ),
    (
        "yantra-dark",
        "Yantra Dark",
        true,
        true,
        "#161310",
        "#ede4da",
        "#e58e3d",
        "#453a30",
        "#63be8b",
        "#dfb14c",
        "#e66a64",
    ),
    (
        "yantra-light",
        "Yantra Light",
        false,
        true,
        "#f9f5f0",
        "#291e14",
        "#8f4b0c",
        "#d0c3b6",
        "#1b6d3f",
        "#8a5b00",
        "#a62424",
    ),
    (
        "slate-night",
        "Slate Night",
        true,
        true,
        "#0f172a",
        "#e2e8f0",
        "#38bdf8",
        "#334155",
        "#4ade80",
        "#facc15",
        "#f87171",
    ),
    (
        "slate-day",
        "Slate Day",
        false,
        true,
        "#f8fafc",
        "#0f172a",
        "#0369a1",
        "#cbd5e1",
        "#15803d",
        "#a16207",
        "#b91c1c",
    ),
    (
        "carbon-blue",
        "Carbon Blue",
        true,
        true,
        "#0d1117",
        "#f0f6fc",
        "#58a6ff",
        "#30363d",
        "#3fb950",
        "#d29922",
        "#ff7b72",
    ),
    (
        "solar-dusk",
        "Solar Dusk",
        true,
        true,
        "#002b36",
        "#eee8d5",
        "#b58900",
        "#586e75",
        "#859900",
        "#cb4b16",
        "#dc322f",
    ),
    (
        "solar-dawn",
        "Solar Dawn",
        false,
        true,
        "#fdf6e3",
        "#073642",
        "#268bd2",
        "#93a1a1",
        "#4b6900",
        "#9c4700",
        "#b81f1c",
    ),
    (
        "nord-frost",
        "Nord Frost",
        true,
        true,
        "#1e222a",
        "#eceff4",
        "#88c0d0",
        "#4c566a",
        "#a3be8c",
        "#ebcb8b",
        "#d06b74",
    ),
    (
        "gruv-warm",
        "Gruv Warm",
        true,
        true,
        "#1d2021",
        "#ebdbb2",
        "#fe8019",
        "#504945",
        "#b8bb26",
        "#fabd2f",
        "#fb4934",
    ),
    (
        "gruv-paper",
        "Gruv Paper",
        false,
        true,
        "#fbf1c7",
        "#282828",
        "#9d3a00",
        "#bdae93",
        "#4c5c00",
        "#8a5a00",
        "#9d0006",
    ),
    (
        "cobalt-ops",
        "Cobalt Ops",
        true,
        true,
        "#0a1628",
        "#eef4ff",
        "#60a5fa",
        "#2b4266",
        "#4ade80",
        "#fbbf24",
        "#fb7185",
    ),
    (
        "amber-tty",
        "Amber TTY",
        true,
        true,
        "#140e06",
        "#ffcf70",
        "#ffb000",
        "#66491d",
        "#9ee493",
        "#ffd166",
        "#ff785a",
    ),
    (
        "mint-lab", "Mint Lab", false, true, "#f0faf6", "#102820", "#0b6e4f", "#a9cfc0", "#0b6e4f",
        "#8a5b00", "#a62424",
    ),
];

/// Returns all built-in JSON theme slugs (`36` themes, `>= 33` per `FF-064`).
pub fn builtin_json_theme_slugs() -> Vec<&'static str> {
    BUILTIN_JSON_THEME_TUPLES
        .iter()
        .map(|entry| entry.0)
        .collect()
}

/// Builds and strictly validates one built-in JSON theme document by slug (`FF-064`).
pub fn builtin_json_theme(slug: &str) -> Result<ThemeSchemaDocument, TuiError> {
    let Some(t) = BUILTIN_JSON_THEME_TUPLES
        .iter()
        .find(|entry| entry.0 == slug)
    else {
        return Err(TuiError::InvalidThemeSchema {
            detail: format!("unknown built-in theme slug `{slug}`"),
        });
    };
    let doc = ThemeSchemaDocument {
        schema_version: 1,
        slug: t.0.to_owned(),
        name: t.1.to_owned(),
        is_dark: t.2,
        cvd_safe: t.3,
        colors: ThemeSchemaColors {
            bg: t.4.to_owned(),
            fg: t.5.to_owned(),
            accent: t.6.to_owned(),
            border: t.7.to_owned(),
            status_pass: t.8.to_owned(),
            status_warn: t.9.to_owned(),
            status_fail: t.10.to_owned(),
        },
    };
    let json = serde_json::to_string(&doc).map_err(|e| TuiError::InvalidThemeSchema {
        detail: e.to_string(),
    })?;
    validate_theme_json(&json)
}

/// Builds and strictly validates all `36` built-in JSON themes (`FF-064`).
pub fn all_builtin_json_themes() -> Result<Vec<ThemeSchemaDocument>, TuiError> {
    BUILTIN_JSON_THEME_TUPLES
        .iter()
        .map(|t| builtin_json_theme(t.0))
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

fn parse_hex_rgb(raw: &str) -> Result<Rgba8, TuiError> {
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
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().read(true).open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_USER_CONFIG_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre.dev(), pre.ino()) {
            return None;
        }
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
    fn read_user_config_bounded_enforces_cap_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-tui-theme-cfg-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let ok = dir.join("config.toml");
        let big = dir.join("big.toml");
        fs::write(&ok, "theme = \"sharbh-dark\"\n").unwrap_or_else(|e| panic!("write ok: {e}"));
        fs::write(&big, "x".repeat((MAX_USER_CONFIG_BYTES as usize) + 64))
            .unwrap_or_else(|e| panic!("write big: {e}"));

        assert_eq!(
            read_user_config_bounded(&ok).as_deref(),
            Some("theme = \"sharbh-dark\"\n")
        );
        assert!(read_user_config_bounded(&big).is_none());
        assert!(read_user_config_bounded(&dir).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&ok, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_user_config_bounded(&link).is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
