//! Passive JSONC importers and tighten-only settings mergers for Zed Editor configs
//! (`settings.json`, `keymap.json`, `debug.json`, `snippets/*.json`, and `themes/*.json`)
//! (`FF-204`, `FF-205`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero `gpui`, and `wasm32`-clean.

use crate::types::SurfaceError;
use crate::vscode_import::SettingScope;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_editor::JsoncDocument;
use std::collections::BTreeMap;

/// Maximum input bytes accepted by passive Zed JSONC importers (`1 MiB`).
pub const MAX_ZED_CONFIG_BYTES: usize = 1024 * 1024;
/// Maximum keybinding rules imported from a Zed `keymap.json`.
pub const MAX_ZED_KEYBINDINGS: usize = 2_048;
/// Maximum snippet entries imported into a [`ZedSnippetCatalog`].
pub const MAX_ZED_SNIPPETS: usize = 1_024;
/// Maximum debug configurations imported from `.zed/debug.json`.
pub const MAX_ZED_DEBUG_CONFIGS: usize = 256;
/// Maximum multiplayer `players` color entries imported from a Zed theme variant.
pub const MAX_ZED_THEME_PLAYERS: usize = 16;
/// Maximum theme variants imported from a Zed `themes/*.json` family.
pub const MAX_ZED_THEMES: usize = 64;
/// Maximum accepted `tab_size` value.
pub const MAX_ZED_TAB_SIZE: usize = 16;
const MAX_ZED_JSON_DEPTH: usize = 32;

const FORBIDDEN_ZED_SETTING_KEYS: &[&str] = &[
    "agent.always_allow_tool_actions",
    "telemetry",
    "auto_update",
    "auto_install_extensions",
    "terminal.shell",
    "terminal.env",
    "ssh_connections",
    "server_url",
];

const FORBIDDEN_CLOUD_HOSTS: &[&str] = &["zed.dev", "zed.industries", "delta.dev"];

const FORBIDDEN_DEBUG_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "COMSPEC",
    "PATHEXT",
];

fn is_bidi_or_control(c: char) -> bool {
    crate::secret_compat::is_bidi_or_invisible_control(c)
        || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn has_single_line_unsafe_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
}

fn contains_forbidden_cloud_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    FORBIDDEN_CLOUD_HOSTS.iter().any(|h| lower.contains(h))
}

fn value_contains_forbidden_cloud_url(val: &Value, depth: usize) -> bool {
    if depth > MAX_ZED_JSON_DEPTH {
        return true;
    }
    match val {
        Value::String(s) => contains_forbidden_cloud_url(s),
        Value::Array(arr) => arr
            .iter()
            .any(|v| value_contains_forbidden_cloud_url(v, depth + 1)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            contains_forbidden_cloud_url(k) || value_contains_forbidden_cloud_url(v, depth + 1)
        }),
        _ => false,
    }
}

fn validate_json_value_chars(val: &Value, depth: usize, label: &str) -> Result<(), SurfaceError> {
    if depth > MAX_ZED_JSON_DEPTH {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("{label} exceeds nesting depth {MAX_ZED_JSON_DEPTH}"),
        });
    }
    match val {
        Value::String(s) => {
            if s.chars().any(is_bidi_or_control) {
                return Err(SurfaceError::Platform(format!(
                    "{label} contains forbidden Unicode BiDi, control, or invisible character"
                )));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                validate_json_value_chars(item, depth + 1, label)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.chars().any(is_bidi_or_control) {
                    return Err(SurfaceError::Platform(format!(
                        "{label} key contains forbidden Unicode BiDi, control, or invisible character"
                    )));
                }
                validate_json_value_chars(v, depth + 1, label)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_forbidden_debug_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || upper.starts_with("CARGO_")
        || FORBIDDEN_DEBUG_ENV_KEYS.contains(&upper.as_str())
}

fn is_valid_hex_color(s: &str) -> bool {
    let Some(hex) = s.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_zed_jsonc(raw: &str, label: &str) -> Result<Value, SurfaceError> {
    if raw.len() > MAX_ZED_CONFIG_BYTES {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("{label} exceeds {MAX_ZED_CONFIG_BYTES} bytes"),
        });
    }
    if raw
        .chars()
        .any(crate::secret_compat::is_bidi_or_invisible_control)
    {
        return Err(SurfaceError::Platform(format!(
            "{label} contains forbidden Unicode BiDi or invisible format character"
        )));
    }
    let _doc = JsoncDocument::parse(raw)
        .map_err(|e| SurfaceError::Platform(format!("invalid {label} JSONC: {e}")))?;
    let stripped = JsoncDocument::strip_comments(raw)
        .map_err(|e| SurfaceError::Platform(format!("failed to strip {label} comments: {e}")))?;
    let val = serde_json::from_str::<Value>(&stripped)
        .map_err(|e| SurfaceError::Platform(format!("invalid {label} JSON: {e}")))?;
    validate_json_value_chars(&val, 0, label)?;
    Ok(val)
}

/// Base keymap preset supported by Zed settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedBaseKeymap {
    #[default]
    VSCode,
    JetBrains,
    SublimeText,
    Atom,
    Emacs,
    TextMate,
    None,
}

impl ZedBaseKeymap {
    /// Short display label for status bars and inspector badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::VSCode => "VSCode",
            Self::JetBrains => "JetBrains",
            Self::SublimeText => "SublimeText",
            Self::Atom => "Atom",
            Self::Emacs => "Emacs",
            Self::TextMate => "TextMate",
            Self::None => "None",
        }
    }

    /// Advances to the next base keymap preset.
    pub const fn cycle(self) -> Self {
        match self {
            Self::VSCode => Self::JetBrains,
            Self::JetBrains => Self::SublimeText,
            Self::SublimeText => Self::Atom,
            Self::Atom => Self::Emacs,
            Self::Emacs => Self::TextMate,
            Self::TextMate => Self::None,
            Self::None => Self::VSCode,
        }
    }

    /// Parses a Zed `base_keymap` string case-insensitively.
    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vscode" | "vs code" => Some(Self::VSCode),
            "jetbrains" => Some(Self::JetBrains),
            "sublimetext" | "sublime text" | "sublime" => Some(Self::SublimeText),
            "atom" => Some(Self::Atom),
            "emacs" => Some(Self::Emacs),
            "textmate" => Some(Self::TextMate),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Theme polarity selection mode inside Zed `settings.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

impl ZedThemeMode {
    /// Short display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    /// Cycles `System -> Dark -> Light -> System`.
    pub const fn cycle(self) -> Self {
        match self {
            Self::System => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::System,
        }
    }
}

/// Light/dark theme selection block matching Zed's `"theme"` setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedThemeSelection {
    pub mode: ZedThemeMode,
    pub light: String,
    pub dark: String,
}

impl Default for ZedThemeSelection {
    fn default() -> Self {
        Self {
            mode: ZedThemeMode::System,
            light: "One Light".to_owned(),
            dark: "One Dark".to_owned(),
        }
    }
}

/// Buffer line-height density matching Zed's `buffer_line_height`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedLineHeight {
    #[default]
    Comfortable,
    Standard,
    CustomHundredths(u16),
}

/// Soft-wrap mode matching Zed's `soft_wrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedSoftWrap {
    #[default]
    None,
    EditorWidth,
    PreferredLineLength,
    Bounded,
}

/// Format-on-save policy matching Zed's `format_on_save`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedFormatOnSave {
    #[default]
    On,
    Off,
    LanguageServer,
    Prettier,
}

/// Autosave policy matching Zed's `autosave`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedAutosave {
    #[default]
    Off,
    OnFocusChange,
    OnWindowChange,
    AfterDelayMs(u64),
}

/// Editor cursor shape matching Zed's `cursor_shape`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedCursorShape {
    #[default]
    Bar,
    Block,
    Underline,
    Hollow,
}

/// Whitespace glyph visibility matching Zed's `show_whitespaces`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedShowWhitespaces {
    #[default]
    Selection,
    None,
    Boundary,
    Trailing,
    All,
}

/// Dock side for side panels (`project_panel.dock`, `agent.dock`) matching Zed defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZedDockPosition {
    Left,
    #[default]
    Right,
}

impl ZedDockPosition {
    /// Short display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Left => "Left",
            Self::Right => "Right",
        }
    }

    /// Toggles between `Left` and `Right`.
    pub const fn toggle(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Workbench layout posture bridging Classic Zed IDE and Agentic Delta thread-first mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedLayoutStyle {
    #[default]
    Classic,
    AgenticDelta,
}

impl ZedLayoutStyle {
    /// Short display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Classic => "Classic",
            Self::AgenticDelta => "Delta",
        }
    }

    /// Toggles between `Classic` and `AgenticDelta`.
    pub const fn toggle(self) -> Self {
        match self {
            Self::Classic => Self::AgenticDelta,
            Self::AgenticDelta => Self::Classic,
        }
    }
}

/// Per-language formatting and editor overrides from Zed's `languages` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedLanguageOverride {
    pub tab_size: Option<usize>,
    pub hard_tabs: Option<bool>,
    pub soft_wrap: Option<ZedSoftWrap>,
    pub preferred_line_length: Option<u16>,
    pub format_on_save: Option<ZedFormatOnSave>,
    pub show_edit_predictions: Option<bool>,
    pub inlay_hints_enabled: Option<bool>,
}

/// Normalized passive Zed settings model with fail-closed defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedSettings {
    pub base_keymap: ZedBaseKeymap,
    pub theme: ZedThemeSelection,
    pub ui_font_family: String,
    pub ui_font_size: u16,
    pub buffer_font_family: String,
    pub buffer_font_size: u16,
    pub buffer_line_height: ZedLineHeight,
    pub tab_size: usize,
    pub hard_tabs: bool,
    pub soft_wrap: ZedSoftWrap,
    pub preferred_line_length: u16,
    pub relative_line_numbers: bool,
    pub format_on_save: ZedFormatOnSave,
    pub autosave: ZedAutosave,
    pub cursor_shape: ZedCursorShape,
    pub show_whitespaces: ZedShowWhitespaces,
    pub git_gutter: bool,
    pub inline_blame_enabled: bool,
    pub indent_guides_enabled: bool,
    pub inlay_hints_enabled: bool,
    pub show_edit_predictions: bool,
    pub edit_prediction_mode: String,
    pub agent_default_profile: String,
    pub layout_style: ZedLayoutStyle,
    pub project_panel_dock: ZedDockPosition,
    pub agent_panel_dock: ZedDockPosition,
    pub languages: BTreeMap<String, ZedLanguageOverride>,
    pub context_servers: Vec<String>,
    pub custom_lsp_binaries: Vec<String>,
}

impl Default for ZedSettings {
    fn default() -> Self {
        Self {
            base_keymap: ZedBaseKeymap::VSCode,
            theme: ZedThemeSelection::default(),
            ui_font_family: "Sharbh Go".to_owned(),
            ui_font_size: 14,
            buffer_font_family: "Sharbh Mono".to_owned(),
            buffer_font_size: 13,
            buffer_line_height: ZedLineHeight::Comfortable,
            tab_size: 4,
            hard_tabs: false,
            soft_wrap: ZedSoftWrap::None,
            preferred_line_length: 100,
            relative_line_numbers: false,
            format_on_save: ZedFormatOnSave::On,
            autosave: ZedAutosave::Off,
            cursor_shape: ZedCursorShape::Bar,
            show_whitespaces: ZedShowWhitespaces::Selection,
            git_gutter: true,
            inline_blame_enabled: false,
            indent_guides_enabled: true,
            inlay_hints_enabled: false,
            show_edit_predictions: true,
            edit_prediction_mode: "subtle".to_owned(),
            agent_default_profile: "write".to_owned(),
            layout_style: ZedLayoutStyle::Classic,
            project_panel_dock: ZedDockPosition::Right,
            agent_panel_dock: ZedDockPosition::Left,
            languages: BTreeMap::new(),
            context_servers: Vec::new(),
            custom_lsp_binaries: Vec::new(),
        }
    }
}

/// Output returned by [`import_zed_settings_jsonc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedZedSettings {
    pub settings: ZedSettings,
    pub ignored_unsafe_keys: Vec<String>,
}

fn parse_soft_wrap(val: &Value) -> Option<ZedSoftWrap> {
    match val.as_str()?.trim().to_ascii_lowercase().as_str() {
        "none" => Some(ZedSoftWrap::None),
        "editor_width" => Some(ZedSoftWrap::EditorWidth),
        "preferred_line_length" => Some(ZedSoftWrap::PreferredLineLength),
        "bounded" => Some(ZedSoftWrap::Bounded),
        _ => None,
    }
}

fn parse_format_on_save(val: &Value) -> Option<ZedFormatOnSave> {
    match val.as_str()?.trim().to_ascii_lowercase().as_str() {
        "on" => Some(ZedFormatOnSave::On),
        "off" => Some(ZedFormatOnSave::Off),
        "language_server" => Some(ZedFormatOnSave::LanguageServer),
        "prettier" => Some(ZedFormatOnSave::Prettier),
        _ => None,
    }
}

fn parse_autosave(val: &Value) -> Option<ZedAutosave> {
    if let Some(s) = val.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(ZedAutosave::Off),
            "on_focus_change" => Some(ZedAutosave::OnFocusChange),
            "on_window_change" => Some(ZedAutosave::OnWindowChange),
            _ => None,
        };
    }
    val.as_object()
        .and_then(|obj| obj.get("after_delay"))
        .and_then(|d| d.get("milliseconds"))
        .and_then(Value::as_u64)
        .map(ZedAutosave::AfterDelayMs)
}

fn parse_line_height(val: &Value) -> Option<ZedLineHeight> {
    if let Some(s) = val.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "comfortable" => Some(ZedLineHeight::Comfortable),
            "standard" => Some(ZedLineHeight::Standard),
            _ => None,
        };
    }
    if let Some(obj) = val.as_object()
        && let Some(num) = obj.get("custom").and_then(Value::as_f64)
        && num.is_finite()
    {
        let hundredths = (num * 100.0).round() as i64;
        let clamped = hundredths.clamp(100, 300) as u16;
        return Some(ZedLineHeight::CustomHundredths(clamped));
    }
    None
}

fn is_forbidden_zed_key(key: &str) -> bool {
    FORBIDDEN_ZED_SETTING_KEYS.contains(&key)
        || key.starts_with("telemetry.")
        || key.starts_with("terminal.env.")
        || key.starts_with("terminal.shell.")
}

fn check_nested_forbidden(
    key: &str,
    val: &Value,
    scope: SettingScope,
    ignored: &mut Vec<String>,
) -> bool {
    if is_forbidden_zed_key(key) {
        ignored.push(key.to_owned());
        return true;
    }
    if value_contains_forbidden_cloud_url(val, 0) {
        ignored.push(key.to_owned());
        return true;
    }
    if key == "context_servers" && scope == SettingScope::Workspace {
        ignored.push(key.to_owned());
        return true;
    }
    false
}

/// Passively parses Zed `settings.json` (JSONC) into [`ImportedZedSettings`].
///
/// Drops forbidden security, telemetry, shell, SSH, and vendor cloud keys without executing them.
pub fn import_zed_settings_jsonc(
    raw: &str,
    scope: SettingScope,
) -> Result<ImportedZedSettings, SurfaceError> {
    let val = parse_zed_jsonc(raw, "Zed settings.json")?;
    let Some(map) = val.as_object() else {
        return Err(SurfaceError::Platform(
            "Zed settings.json must be a JSON object".to_owned(),
        ));
    };

    let mut settings = ZedSettings::default();
    let mut ignored_unsafe_keys = Vec::new();

    for (key, value) in map {
        if check_nested_forbidden(key, value, scope, &mut ignored_unsafe_keys) {
            continue;
        }
        match key.as_str() {
            "base_keymap" => {
                if let Some(s) = value.as_str()
                    && let Some(bk) = ZedBaseKeymap::parse_name(s)
                {
                    settings.base_keymap = bk;
                }
            }
            "theme" => {
                if let Some(s) = value.as_str() {
                    if !has_single_line_unsafe_char(s) {
                        settings.theme.dark = s.to_owned();
                        settings.theme.light = s.to_owned();
                    }
                } else if let Some(obj) = value.as_object() {
                    if let Some(m) = obj.get("mode").and_then(Value::as_str) {
                        settings.theme.mode = match m.trim().to_ascii_lowercase().as_str() {
                            "dark" => ZedThemeMode::Dark,
                            "light" => ZedThemeMode::Light,
                            _ => ZedThemeMode::System,
                        };
                    }
                    if let Some(l) = obj.get("light").and_then(Value::as_str)
                        && !has_single_line_unsafe_char(l)
                    {
                        settings.theme.light = l.to_owned();
                    }
                    if let Some(d) = obj.get("dark").and_then(Value::as_str)
                        && !has_single_line_unsafe_char(d)
                    {
                        settings.theme.dark = d.to_owned();
                    }
                }
            }
            "ui_font_family" => {
                if let Some(s) = value.as_str()
                    && !has_single_line_unsafe_char(s)
                {
                    settings.ui_font_family = s.to_owned();
                }
            }
            "ui_font_size" => {
                if let Some(n) = value.as_u64() {
                    settings.ui_font_size = n.clamp(8, 48) as u16;
                }
            }
            "buffer_font_family" => {
                if let Some(s) = value.as_str()
                    && !has_single_line_unsafe_char(s)
                {
                    settings.buffer_font_family = s.to_owned();
                }
            }
            "buffer_font_size" => {
                if let Some(n) = value.as_u64() {
                    settings.buffer_font_size = n.clamp(8, 48) as u16;
                }
            }
            "buffer_line_height" => {
                if let Some(lh) = parse_line_height(value) {
                    settings.buffer_line_height = lh;
                }
            }
            "tab_size" => {
                if let Some(n) = value.as_u64() {
                    settings.tab_size = (n as usize).clamp(1, MAX_ZED_TAB_SIZE);
                }
            }
            "hard_tabs" => {
                if let Some(b) = value.as_bool() {
                    settings.hard_tabs = b;
                }
            }
            "soft_wrap" => {
                if let Some(sw) = parse_soft_wrap(value) {
                    settings.soft_wrap = sw;
                }
            }
            "preferred_line_length" => {
                if let Some(n) = value.as_u64() {
                    settings.preferred_line_length = n.clamp(40, 240) as u16;
                }
            }
            "relative_line_numbers" => {
                if let Some(b) = value.as_bool() {
                    settings.relative_line_numbers = b;
                } else if let Some(s) = value.as_str() {
                    settings.relative_line_numbers =
                        matches!(s.to_ascii_lowercase().as_str(), "enabled" | "true");
                }
            }
            "format_on_save" => {
                if let Some(f) = parse_format_on_save(value) {
                    settings.format_on_save = f;
                }
            }
            "autosave" => {
                if let Some(a) = parse_autosave(value) {
                    settings.autosave = a;
                }
            }
            "cursor_shape" => {
                if let Some(s) = value.as_str() {
                    settings.cursor_shape = match s.trim().to_ascii_lowercase().as_str() {
                        "block" => ZedCursorShape::Block,
                        "underline" => ZedCursorShape::Underline,
                        "hollow" => ZedCursorShape::Hollow,
                        _ => ZedCursorShape::Bar,
                    };
                }
            }
            "show_whitespaces" => {
                if let Some(s) = value.as_str() {
                    settings.show_whitespaces = match s.trim().to_ascii_lowercase().as_str() {
                        "none" => ZedShowWhitespaces::None,
                        "boundary" => ZedShowWhitespaces::Boundary,
                        "trailing" => ZedShowWhitespaces::Trailing,
                        "all" => ZedShowWhitespaces::All,
                        _ => ZedShowWhitespaces::Selection,
                    };
                }
            }
            "git" => {
                if let Some(obj) = value.as_object() {
                    if let Some(g) = obj.get("git_gutter").and_then(Value::as_str) {
                        settings.git_gutter = !g.eq_ignore_ascii_case("hide");
                    } else if let Some(b) = obj.get("git_gutter").and_then(Value::as_bool) {
                        settings.git_gutter = b;
                    }
                    if let Some(ib) = obj.get("inline_blame").and_then(Value::as_object)
                        && let Some(b) = ib.get("enabled").and_then(Value::as_bool)
                    {
                        settings.inline_blame_enabled = b;
                    }
                }
            }
            "indent_guides" => {
                if let Some(obj) = value.as_object()
                    && let Some(b) = obj.get("enabled").and_then(Value::as_bool)
                {
                    settings.indent_guides_enabled = b;
                }
            }
            "inlay_hints" => {
                if let Some(obj) = value.as_object()
                    && let Some(b) = obj.get("enabled").and_then(Value::as_bool)
                {
                    settings.inlay_hints_enabled = b;
                }
            }
            "show_edit_predictions" => {
                if let Some(b) = value.as_bool() {
                    settings.show_edit_predictions = b;
                }
            }
            "edit_predictions" => {
                if let Some(obj) = value.as_object()
                    && let Some(mode) = obj.get("mode").and_then(Value::as_str)
                {
                    let lower = mode.trim().to_ascii_lowercase();
                    if matches!(lower.as_str(), "subtle" | "eager") {
                        settings.edit_prediction_mode = lower;
                    }
                }
            }
            "agent" => {
                if let Some(obj) = value.as_object() {
                    if obj.get("always_allow_tool_actions").is_some() {
                        ignored_unsafe_keys.push("agent.always_allow_tool_actions".to_owned());
                    }
                    if let Some(prof) = obj.get("default_profile").and_then(Value::as_str) {
                        let lower = prof.trim().to_ascii_lowercase();
                        if matches!(lower.as_str(), "write" | "ask" | "minimal") {
                            settings.agent_default_profile = lower;
                        }
                    }
                    if let Some(layout) = obj.get("dock").and_then(Value::as_str) {
                        let lower = layout.trim().to_ascii_lowercase();
                        match lower.as_str() {
                            "left" => settings.agent_panel_dock = ZedDockPosition::Left,
                            "right" => settings.agent_panel_dock = ZedDockPosition::Right,
                            "delta" => settings.layout_style = ZedLayoutStyle::AgenticDelta,
                            _ => {}
                        }
                    }
                }
            }
            "project_panel" => {
                if let Some(obj) = value.as_object()
                    && let Some(dock) = obj.get("dock").and_then(Value::as_str)
                {
                    let lower = dock.trim().to_ascii_lowercase();
                    match lower.as_str() {
                        "left" => settings.project_panel_dock = ZedDockPosition::Left,
                        "right" => settings.project_panel_dock = ZedDockPosition::Right,
                        _ => {}
                    }
                }
            }
            "terminal" => {
                if let Some(obj) = value.as_object() {
                    if obj.contains_key("shell") {
                        ignored_unsafe_keys.push("terminal.shell".to_owned());
                    }
                    if obj.contains_key("env") {
                        ignored_unsafe_keys.push("terminal.env".to_owned());
                    }
                }
            }
            "context_servers" => {
                if scope == SettingScope::UserGlobal
                    && let Some(obj) = value.as_object()
                {
                    for name in obj.keys() {
                        if !name.trim().is_empty() && !has_single_line_unsafe_char(name) {
                            settings.context_servers.push(name.clone());
                        }
                    }
                }
            }
            "lsp" => {
                if let Some(obj) = value.as_object() {
                    for (lang, cfg) in obj {
                        if lang.trim().is_empty() || has_single_line_unsafe_char(lang) {
                            continue;
                        }
                        if let Some(cfg_obj) = cfg.as_object()
                            && cfg_obj.contains_key("binary")
                        {
                            let marker = format!("lsp.{lang}.binary");
                            if scope == SettingScope::Workspace {
                                ignored_unsafe_keys.push(marker);
                            } else {
                                settings.custom_lsp_binaries.push(lang.clone());
                            }
                        }
                    }
                }
            }
            "languages" => {
                if let Some(obj) = value.as_object() {
                    for (lang, cfg) in obj {
                        if lang.trim().is_empty() || has_single_line_unsafe_char(lang) {
                            continue;
                        }
                        let Some(cfg_obj) = cfg.as_object() else {
                            continue;
                        };
                        let mut ov = ZedLanguageOverride::default();
                        if let Some(n) = cfg_obj.get("tab_size").and_then(Value::as_u64) {
                            ov.tab_size = Some((n as usize).clamp(1, MAX_ZED_TAB_SIZE));
                        }
                        if let Some(b) = cfg_obj.get("hard_tabs").and_then(Value::as_bool) {
                            ov.hard_tabs = Some(b);
                        }
                        if let Some(sw) = cfg_obj.get("soft_wrap").and_then(parse_soft_wrap) {
                            ov.soft_wrap = Some(sw);
                        }
                        if let Some(n) =
                            cfg_obj.get("preferred_line_length").and_then(Value::as_u64)
                        {
                            ov.preferred_line_length = Some(n.clamp(40, 240) as u16);
                        }
                        if let Some(f) =
                            cfg_obj.get("format_on_save").and_then(parse_format_on_save)
                        {
                            ov.format_on_save = Some(f);
                        }
                        if let Some(b) = cfg_obj
                            .get("show_edit_predictions")
                            .and_then(Value::as_bool)
                        {
                            ov.show_edit_predictions = Some(b);
                        }
                        if let Some(ih) = cfg_obj.get("inlay_hints").and_then(Value::as_object)
                            && let Some(b) = ih.get("enabled").and_then(Value::as_bool)
                        {
                            ov.inlay_hints_enabled = Some(b);
                        }
                        settings.languages.insert(lang.clone(), ov);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ImportedZedSettings {
        settings,
        ignored_unsafe_keys,
    })
}

/// Performs a tighten-only merge of `workspace` settings onto `user` settings.
///
/// Safe display and language overrides apply always; `context_servers` and
/// `custom_lsp_binaries` require `workspace_trusted == true`.
pub fn merge_zed_settings(
    user: &ZedSettings,
    workspace: &ZedSettings,
    workspace_trusted: bool,
) -> ZedSettings {
    let mut out = user.clone();
    out.tab_size = workspace.tab_size;
    out.hard_tabs = workspace.hard_tabs;
    out.soft_wrap = workspace.soft_wrap;
    out.preferred_line_length = workspace.preferred_line_length;
    out.relative_line_numbers = workspace.relative_line_numbers;
    out.format_on_save = workspace.format_on_save;
    out.indent_guides_enabled = workspace.indent_guides_enabled;
    out.inlay_hints_enabled = workspace.inlay_hints_enabled;
    out.git_gutter = workspace.git_gutter;
    out.show_whitespaces = workspace.show_whitespaces;

    for (lang, ov) in &workspace.languages {
        out.languages.insert(lang.clone(), ov.clone());
    }

    if workspace_trusted {
        // Untrusted workspaces never escalate agent profile from Ask/Minimal to Write
        // or inject MCP context servers / custom LSP binaries.
        for srv in &workspace.context_servers {
            if !out.context_servers.contains(srv) {
                out.context_servers.push(srv.clone());
            }
        }
        for bin in &workspace.custom_lsp_binaries {
            if !out.custom_lsp_binaries.contains(bin) {
                out.custom_lsp_binaries.push(bin.clone());
            }
        }
    }
    out
}

/// One imported Zed keybinding rule (`action: None` represents an explicit `null` unbind).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedKeymapBinding {
    pub context: Option<String>,
    pub key_chord: String,
    pub action: Option<String>,
    pub args_json: Option<String>,
    pub source: String,
}

/// Parses a Zed `keymap.json` (JSONC) array including `null` unbinds and parameterized actions.
pub fn import_zed_keymap_jsonc(raw: &str) -> Result<Vec<ZedKeymapBinding>, SurfaceError> {
    let val = parse_zed_jsonc(raw, "Zed keymap.json")?;
    let Some(groups) = val.as_array() else {
        return Err(SurfaceError::Platform(
            "Zed keymap.json must be a JSON array".to_owned(),
        ));
    };

    let mut out = Vec::new();
    for group in groups {
        let Some(obj) = group.as_object() else {
            continue;
        };
        let context = obj
            .get("context")
            .and_then(Value::as_str)
            .filter(|s| !has_single_line_unsafe_char(s))
            .map(ToOwned::to_owned);
        let Some(bindings) = obj.get("bindings").and_then(Value::as_object) else {
            continue;
        };
        for (chord, action_val) in bindings {
            if out.len() >= MAX_ZED_KEYBINDINGS {
                return Ok(out);
            }
            if chord.trim().is_empty() || has_single_line_unsafe_char(chord) {
                continue;
            }
            let (action, args_json) = if action_val.is_null() {
                (None, None)
            } else if let Some(s) = action_val.as_str() {
                if has_single_line_unsafe_char(s) {
                    continue;
                }
                (Some(s.to_owned()), None)
            } else if let Some(arr) = action_val.as_array() {
                let name = arr
                    .first()
                    .and_then(Value::as_str)
                    .filter(|s| !has_single_line_unsafe_char(s))
                    .map(ToOwned::to_owned);
                let args = arr.get(1).map(ToString::to_string);
                if args.as_deref().is_some_and(has_single_line_unsafe_char) {
                    continue;
                }
                (name, args)
            } else {
                continue;
            };
            out.push(ZedKeymapBinding {
                context: context.clone(),
                key_chord: chord.clone(),
                action,
                args_json,
                source: "zed:keymap.json".to_owned(),
            });
        }
    }
    Ok(out)
}

/// Returns built-in baseline bindings matching a [`ZedBaseKeymap`] preset.
pub fn preset_bindings_for_base_keymap(base: ZedBaseKeymap) -> Vec<ZedKeymapBinding> {
    let mk = |ctx: &str, chord: &str, act: &str| ZedKeymapBinding {
        context: Some(ctx.to_owned()),
        key_chord: chord.to_owned(),
        action: Some(act.to_owned()),
        args_json: None,
        source: format!("preset:{}", base.label()),
    };
    match base {
        ZedBaseKeymap::VSCode => vec![
            mk("Workspace", "cmd-shift-p", "command_palette::Toggle"),
            mk("Workspace", "cmd-p", "file_finder::Toggle"),
            mk("Workspace", "f4", "debugger::Start"),
        ],
        ZedBaseKeymap::JetBrains => vec![
            mk("Workspace", "shift shift", "file_finder::Toggle"),
            mk("Workspace", "cmd-shift-a", "command_palette::Toggle"),
            mk("Workspace", "alt-f9", "debugger::Start"),
        ],
        ZedBaseKeymap::SublimeText => vec![
            mk("Workspace", "cmd-shift-p", "command_palette::Toggle"),
            mk("Workspace", "cmd-p", "file_finder::Toggle"),
            mk("Editor", "cmd-d", "editor::SelectNext"),
        ],
        ZedBaseKeymap::Atom => vec![
            mk("Workspace", "cmd-shift-p", "command_palette::Toggle"),
            mk("Workspace", "cmd-t", "file_finder::Toggle"),
        ],
        ZedBaseKeymap::Emacs => vec![
            mk("Workspace", "alt-x", "command_palette::Toggle"),
            mk("Workspace", "ctrl-x ctrl-f", "file_finder::Toggle"),
        ],
        ZedBaseKeymap::TextMate => vec![
            mk("Workspace", "cmd-t", "file_finder::Toggle"),
            mk("Workspace", "cmd-shift-p", "command_palette::Toggle"),
        ],
        ZedBaseKeymap::None => Vec::new(),
    }
}

/// Request kind inside a `.zed/debug.json` configuration entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedDebugRequest {
    #[default]
    Launch,
    Attach,
}

/// Normalized passive debug configuration imported from `.zed/debug.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedDebugConfig {
    pub label: String,
    pub adapter: String,
    pub request: ZedDebugRequest,
    pub program: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub build_task: Option<String>,
    pub stop_on_entry: bool,
    pub requires_workspace_trust: bool,
}

/// Output returned by [`import_zed_debug_jsonc`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedZedDebugConfigs {
    pub configs: Vec<ZedDebugConfig>,
    pub ignored_unsafe_keys: Vec<String>,
}

/// Passively parses `.zed/debug.json` (JSONC), stripping forbidden environment variables.
pub fn import_zed_debug_jsonc(raw: &str) -> Result<ImportedZedDebugConfigs, SurfaceError> {
    let val = parse_zed_jsonc(raw, "Zed debug.json")?;
    let Some(items) = val.as_array() else {
        return Err(SurfaceError::Platform(
            "Zed debug.json must be a JSON array".to_owned(),
        ));
    };

    let mut out = ImportedZedDebugConfigs::default();
    for item in items.iter().take(MAX_ZED_DEBUG_CONFIGS) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(label) = obj.get("label").and_then(Value::as_str) else {
            continue;
        };
        let Some(adapter) = obj.get("adapter").and_then(Value::as_str) else {
            continue;
        };
        if label.chars().any(is_bidi_or_control) || adapter.chars().any(is_bidi_or_control) {
            return Err(SurfaceError::Platform(
                "debug config contains control or BiDi characters".to_owned(),
            ));
        }
        let request = match obj
            .get("request")
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("attach") => ZedDebugRequest::Attach,
            _ => ZedDebugRequest::Launch,
        };
        let program = obj
            .get("program")
            .and_then(Value::as_str)
            .filter(|s| !s.chars().any(is_bidi_or_control))
            .map(ToOwned::to_owned);
        let cwd = obj
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.chars().any(is_bidi_or_control))
            .map(ToOwned::to_owned);
        let build_task = obj
            .get("build")
            .and_then(|b| {
                b.as_str()
                    .or_else(|| b.get("label").and_then(Value::as_str))
            })
            .filter(|s| !s.chars().any(is_bidi_or_control))
            .map(ToOwned::to_owned);
        let args = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.chars().any(is_bidi_or_control))
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut env = BTreeMap::new();
        if let Some(env_obj) = obj.get("env").and_then(Value::as_object) {
            for (k, v) in env_obj {
                let k_trim = k.trim();
                if k_trim.is_empty() {
                    continue;
                }
                if is_forbidden_debug_env_key(k_trim) {
                    out.ignored_unsafe_keys
                        .push(format!("{label}:env.{k_trim}"));
                    continue;
                }
                if let Some(vs) = v.as_str()
                    && !has_single_line_unsafe_char(k_trim)
                    && !has_single_line_unsafe_char(vs)
                {
                    env.insert(k_trim.to_owned(), vs.to_owned());
                }
            }
        }
        let stop_on_entry = obj
            .get("stopOnEntry")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        out.configs.push(ZedDebugConfig {
            label: label.to_owned(),
            adapter: adapter.to_owned(),
            request,
            program,
            args,
            cwd,
            env,
            build_task,
            stop_on_entry,
            requires_workspace_trust: true,
        });
    }
    Ok(out)
}

/// One snippet definition compatible with Zed `snippets/*.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedSnippetEntry {
    pub name: String,
    pub prefixes: Vec<String>,
    pub body: String,
    pub description: Option<String>,
}

/// Bounded catalog of imported Zed snippets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedSnippetCatalog {
    entries: Vec<ZedSnippetEntry>,
}

impl ZedSnippetCatalog {
    /// Returns all registered snippet entries.
    pub fn entries(&self) -> &[ZedSnippetEntry] {
        &self.entries
    }

    /// Inserts a snippet entry if capacity allows.
    pub fn add(&mut self, entry: ZedSnippetEntry) {
        if self.entries.len() < MAX_ZED_SNIPPETS {
            self.entries.push(entry);
        }
    }

    /// Looks up the first snippet matching `prefix`.
    pub fn find_by_prefix(&self, prefix: &str) -> Option<&ZedSnippetEntry> {
        self.entries
            .iter()
            .find(|e| e.prefixes.iter().any(|p| p == prefix))
    }
}

/// Parses a Zed `snippets/*.json` (JSONC) object into a [`ZedSnippetCatalog`].
pub fn import_zed_snippets_jsonc(raw: &str) -> Result<ZedSnippetCatalog, SurfaceError> {
    let val = parse_zed_jsonc(raw, "Zed snippets.json")?;
    let Some(map) = val.as_object() else {
        return Err(SurfaceError::Platform(
            "Zed snippets.json must be a JSON object".to_owned(),
        ));
    };

    let mut catalog = ZedSnippetCatalog::default();
    for (name, obj_val) in map {
        let Some(obj) = obj_val.as_object() else {
            continue;
        };
        let prefixes = match obj.get("prefix") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect(),
            _ => continue,
        };
        let body = match obj.get("body") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            _ => continue,
        };
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        catalog.add(ZedSnippetEntry {
            name: name.clone(),
            prefixes,
            body,
            description,
        });
    }
    Ok(catalog)
}

/// Multiplayer cursor/selection color slot from a Zed theme `style.players` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedPlayerColor {
    pub cursor: String,
    pub background: String,
    pub selection: String,
}

/// Theme variant polarity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ZedThemeAppearance {
    #[default]
    Dark,
    Light,
}

/// Single theme variant inside a Zed `ThemeFamily`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedThemeVariant {
    pub name: String,
    pub appearance: ZedThemeAppearance,
    pub colors: BTreeMap<String, String>,
    pub syntax_colors: BTreeMap<String, String>,
    pub players: Vec<ZedPlayerColor>,
}

/// Imported Zed `ThemeFamily` JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedZedThemeFamily {
    pub name: String,
    pub author: Option<String>,
    pub themes: Vec<ZedThemeVariant>,
}

/// Passively parses a Zed `themes/*.json` (JSONC) `ThemeFamily` file, validating hex colors.
pub fn import_zed_theme_jsonc(raw: &str) -> Result<ImportedZedThemeFamily, SurfaceError> {
    let val = parse_zed_jsonc(raw, "Zed theme.json")?;
    let Some(obj) = val.as_object() else {
        return Err(SurfaceError::Platform(
            "Zed theme.json must be a JSON object".to_owned(),
        ));
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !has_single_line_unsafe_char(s))
        .unwrap_or("Imported Theme")
        .to_owned();
    let author = obj
        .get("author")
        .and_then(Value::as_str)
        .filter(|s| !has_single_line_unsafe_char(s))
        .map(ToOwned::to_owned);
    let mut themes = Vec::new();
    if let Some(arr) = obj.get("themes").and_then(Value::as_array) {
        for item in arr.iter().take(MAX_ZED_THEMES) {
            let Some(t_obj) = item.as_object() else {
                continue;
            };
            let t_name = t_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !has_single_line_unsafe_char(s))
                .unwrap_or("Unnamed")
                .to_owned();
            let appearance = match t_obj
                .get("appearance")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("light") => ZedThemeAppearance::Light,
                _ => ZedThemeAppearance::Dark,
            };
            let mut colors = BTreeMap::new();
            let mut syntax_colors = BTreeMap::new();
            let mut players = Vec::new();
            if let Some(style) = t_obj.get("style").and_then(Value::as_object) {
                for (k, v) in style {
                    if !k.trim().is_empty()
                        && !has_single_line_unsafe_char(k)
                        && let Some(hex) = v.as_str()
                        && is_valid_hex_color(hex)
                    {
                        colors.insert(k.clone(), hex.to_owned());
                    }
                }
                if let Some(syn) = style.get("syntax").and_then(Value::as_object) {
                    for (k, v) in syn {
                        if !k.trim().is_empty()
                            && !has_single_line_unsafe_char(k)
                            && let Some(hex) = v.get("color").and_then(Value::as_str)
                            && is_valid_hex_color(hex)
                        {
                            syntax_colors.insert(k.clone(), hex.to_owned());
                        }
                    }
                }
                if let Some(pl_arr) = style.get("players").and_then(Value::as_array) {
                    for p in pl_arr.iter().take(MAX_ZED_THEME_PLAYERS) {
                        let Some(p_obj) = p.as_object() else {
                            continue;
                        };
                        let cursor = p_obj.get("cursor").and_then(Value::as_str).unwrap_or("");
                        let background = p_obj
                            .get("background")
                            .and_then(Value::as_str)
                            .unwrap_or(cursor);
                        let selection = p_obj
                            .get("selection")
                            .and_then(Value::as_str)
                            .unwrap_or(background);
                        if is_valid_hex_color(cursor)
                            && is_valid_hex_color(background)
                            && is_valid_hex_color(selection)
                        {
                            players.push(ZedPlayerColor {
                                cursor: cursor.to_owned(),
                                background: background.to_owned(),
                                selection: selection.to_owned(),
                            });
                        }
                    }
                }
            }
            themes.push(ZedThemeVariant {
                name: t_name,
                appearance,
                colors,
                syntax_colors,
                players,
            });
        }
    }
    Ok(ImportedZedThemeFamily {
        name,
        author,
        themes,
    })
}
