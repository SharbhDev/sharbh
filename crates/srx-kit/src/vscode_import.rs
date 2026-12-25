//! Headless GUI Settings/Keybindings editor models and passive one-way VS Code JSONC
//! importers (`FF-075`, `FF-150`).
//!
//! Enforces tighten-only `ConfigLayer` semantics: untrusted workspace overrides and imported
//! VS Code configs never enable security-sensitive, telemetry, exthost, or env-injection keys.

use crate::types::SurfaceError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_editor::JsoncDocument;
use std::collections::BTreeMap;

/// Maximum input bytes accepted by passive VS Code JSONC importers (`1 MiB`).
pub const MAX_VSCODE_IMPORT_BYTES: usize = 1024 * 1024;

/// Maximum keybinding rules returned by [`import_vscode_keybindings_jsonc`].
pub const MAX_IMPORTED_KEYBINDINGS: usize = 2_048;

/// Maximum theme color tokens retained by [`import_vscode_theme_jsonc`].
pub const MAX_IMPORTED_THEME_COLORS: usize = 1_024;

/// Maximum entries recorded in `skipped_keys` / `blocked_security_keys` per settings import.
pub const MAX_IMPORTED_SETTINGS_KEYS: usize = 512;

/// Maximum top-level keys allowed in a VS Code `settings.json` object.
pub const MAX_SETTINGS_OBJECT_ENTRIES: usize = 4_096;

const MAX_VSCODE_TOKEN_BYTES: usize = 128;
const MAX_VSCODE_COMMAND_BYTES: usize = 256;
const MAX_VSCODE_WHEN_BYTES: usize = 512;

const MAX_SETTING_KEY_BYTES: usize = 256;

fn is_bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_safe_setting_key(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.len() <= MAX_SETTING_KEY_BYTES
        && !value.chars().any(is_bidi_or_control)
}

fn sanitize_vscode_token(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if is_bidi_or_control(ch) {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn is_safe_vscode_theme_color_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_VSCODE_TOKEN_BYTES
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_blocked_vscode_command(cmd: &str) -> bool {
    cmd.trim()
        .eq_ignore_ascii_case("workbench.action.terminal.sendsequence")
}

fn push_bounded_key(target: &mut Vec<String>, raw_key: &str) {
    if target.len() >= MAX_IMPORTED_SETTINGS_KEYS {
        return;
    }
    let clean = sanitize_vscode_token(raw_key, MAX_VSCODE_TOKEN_BYTES);
    if !clean.is_empty() {
        target.push(clean);
    }
}

/// Interactive chord capture state machine for the GUI Keybindings editor.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChordCaptureState {
    #[default]
    Idle,
    RecordingFirst,
    RecordingSecond {
        first: String,
    },
    Captured(String),
}

impl ChordCaptureState {
    /// Begins capturing a new keybinding chord.
    pub fn start(&mut self) {
        *self = Self::RecordingFirst;
    }

    /// Feeds one pressed key chord token into the capture state machine.
    pub fn record_key(&mut self, chord: impl Into<String>, wait_for_second: bool) {
        let chord = chord.into();
        match self {
            Self::RecordingFirst => {
                if wait_for_second {
                    *self = Self::RecordingSecond { first: chord };
                } else {
                    *self = Self::Captured(chord);
                }
            }
            Self::RecordingSecond { first } => {
                *self = Self::Captured(format!("{first} {chord}"));
            }
            _ => {}
        }
    }

    /// Cancels chord capture back to [`ChordCaptureState::Idle`].
    pub fn cancel(&mut self) {
        *self = Self::Idle;
    }
}

/// Editable row displayed inside the GUI Keybindings editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeybindingEditorRow {
    pub command_id: String,
    pub key_chord: String,
    pub when_clause: Option<String>,
    pub source: String,
    pub is_removal: bool,
}

/// Headless GUI Keybindings editor model with search and conflict detection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeybindingEditorModel {
    rows: Vec<KeybindingEditorRow>,
}

impl KeybindingEditorModel {
    /// Creates a keybindings editor seeded with `rows`.
    pub fn new(rows: Vec<KeybindingEditorRow>) -> Self {
        Self { rows }
    }

    /// Returns all keybinding rows.
    pub fn rows(&self) -> &[KeybindingEditorRow] {
        &self.rows
    }

    /// Filters rows matching `query` across command ID, chord, and `when` clause.
    pub fn search(&self, query: &str) -> Vec<usize> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return (0..self.rows.len()).collect();
        }
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.command_id.to_ascii_lowercase().contains(&q)
                    || r.key_chord.to_ascii_lowercase().contains(&q)
                    || r.when_clause
                        .as_deref()
                        .is_some_and(|w| w.to_ascii_lowercase().contains(&q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns indices of non-removal rows sharing the same chord and `when` clause.
    pub fn detect_conflicts(&self, chord: &str, when_clause: Option<&str>) -> Vec<usize> {
        let target = chord.trim().to_ascii_lowercase();
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                !r.is_removal
                    && r.key_chord.trim().to_ascii_lowercase() == target
                    && r.when_clause.as_deref() == when_clause
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Adds or replaces a user override for `command_id`.
    pub fn set_override(
        &mut self,
        command_id: impl Into<String>,
        key_chord: impl Into<String>,
        when_clause: Option<String>,
    ) {
        let cmd = command_id.into();
        let chord = key_chord.into();
        if let Some(existing) = self
            .rows
            .iter_mut()
            .find(|r| r.command_id == cmd && r.source == "user")
        {
            existing.key_chord = chord;
            existing.when_clause = when_clause;
            existing.is_removal = false;
            return;
        }
        self.rows.push(KeybindingEditorRow {
            command_id: cmd,
            key_chord: chord,
            when_clause,
            source: "user".to_owned(),
            is_removal: false,
        });
    }

    /// Removes any user override for `command_id`.
    pub fn reset_override(&mut self, command_id: &str) -> bool {
        let before = self.rows.len();
        self.rows
            .retain(|r| !(r.command_id == command_id && r.source == "user"));
        self.rows.len() != before
    }
}

/// Configuration layer scope for GUI settings search/edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingScope {
    UserGlobal,
    Workspace,
}

/// Typed preference value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingValue {
    Bool(bool),
    Int(i64),
    Text(String),
}

/// Schema entry rendered by the GUI Settings editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingSchemaItem {
    pub key: String,
    pub title: String,
    pub description: String,
    pub default_value: SettingValue,
    pub security_sensitive: bool,
}

const FORBIDDEN_WORKSPACE_SETTING_PREFIXES: &[&str] = &[
    "security.",
    "sandbox.",
    "policy.",
    "telemetry.",
    "terminal.integrated.env.",
    "terminal.integrated.shell",
    "terminal.integrated.defaultprofile",
    "terminal.integrated.profiles.",
    "terminal.integrated.automationprofile",
    "extensions.",
    "workbench.startupeditor",
    "http.proxy",
    "mcp.",
    "remote.",
    "git.path",
    "git.sshcommand",
];

fn is_forbidden_workspace_key(key: &str) -> bool {
    let norm = key.trim().to_ascii_lowercase();
    FORBIDDEN_WORKSPACE_SETTING_PREFIXES
        .iter()
        .any(|p| norm.starts_with(p))
        || is_blocked_vscode_key(&norm)
}

/// Headless searchable Settings model with tighten-only workspace override enforcement.
#[derive(Debug, Clone, Default)]
pub struct SettingsSearchModel {
    schema: Vec<SettingSchemaItem>,
    user_overrides: BTreeMap<String, SettingValue>,
    workspace_overrides: BTreeMap<String, SettingValue>,
}

impl SettingsSearchModel {
    /// Creates a model backed by `schema`.
    pub fn new(schema: Vec<SettingSchemaItem>) -> Self {
        Self {
            schema,
            user_overrides: BTreeMap::new(),
            workspace_overrides: BTreeMap::new(),
        }
    }

    /// Searches schema entries by key, title, or description.
    pub fn search(&self, query: &str) -> Vec<&SettingSchemaItem> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.schema.iter().collect();
        }
        self.schema
            .iter()
            .filter(|s| {
                s.key.to_ascii_lowercase().contains(&q)
                    || s.title.to_ascii_lowercase().contains(&q)
                    || s.description.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Applies an override; blocks security-sensitive keys at [`SettingScope::Workspace`].
    pub fn apply_override(
        &mut self,
        scope: SettingScope,
        key: impl Into<String>,
        value: SettingValue,
    ) -> Result<(), SurfaceError> {
        let key = key.into();
        if !is_safe_setting_key(&key) {
            return Err(SurfaceError::Platform(
                "setting key must be trimmed, <= 256 bytes, and free of control or invisible chars"
                    .to_owned(),
            ));
        }
        if scope == SettingScope::Workspace {
            let marked_sensitive = self
                .schema
                .iter()
                .find(|s| s.key.eq_ignore_ascii_case(&key))
                .is_some_and(|s| s.security_sensitive);
            if marked_sensitive || is_forbidden_workspace_key(&key) {
                return Err(SurfaceError::Platform(format!(
                    "workspace override denied for security-sensitive key: {key}"
                )));
            }
            self.workspace_overrides.insert(key, value);
        } else {
            self.user_overrides.insert(key, value);
        }
        Ok(())
    }

    /// Resolves effective value (`Workspace > UserGlobal > Default`).
    pub fn effective(&self, key: &str) -> Option<&SettingValue> {
        self.workspace_overrides
            .get(key)
            .or_else(|| self.user_overrides.get(key))
            .or_else(|| {
                self.schema
                    .iter()
                    .find(|s| s.key == key)
                    .map(|s| &s.default_value)
            })
    }

    /// Returns `(key, default_value, user_override)` triples for the Split Settings Editor.
    pub fn split_view_rows(&self) -> Vec<(String, SettingValue, Option<SettingValue>)> {
        self.schema
            .iter()
            .map(|item| {
                (
                    item.key.clone(),
                    item.default_value.clone(),
                    self.user_overrides.get(&item.key).cloned(),
                )
            })
            .collect()
    }
}

/// Safe subset of settings extracted passively from VS Code `settings.json` (JSONC).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedVsCodeSettings {
    pub tab_size: Option<u32>,
    pub word_wrap: Option<String>,
    pub font_size: Option<u32>,
    pub minimap_enabled: Option<bool>,
    pub sticky_scroll_enabled: Option<bool>,
    pub bracket_colorization: Option<bool>,
    pub auto_save: Option<String>,
    pub auto_save_delay_ms: Option<u32>,
    pub color_theme: Option<String>,
    pub sidebar_right: Option<bool>,
    pub imported_keys: Vec<String>,
    pub skipped_keys: Vec<String>,
    pub blocked_security_keys: Vec<String>,
}

fn is_blocked_vscode_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("terminal.integrated.env.")
        || lower.starts_with("terminal.integrated.shell")
        || lower.starts_with("terminal.integrated.defaultprofile")
        || lower.starts_with("terminal.integrated.profiles.")
        || lower.starts_with("terminal.integrated.automationprofile")
        || lower.starts_with("security.")
        || lower.starts_with("sandbox.")
        || lower.starts_with("policy.")
        || lower.starts_with("workbench.startupeditor")
        || lower.starts_with("telemetry.")
        || lower.starts_with("extensions.")
        || lower.starts_with("http.proxy")
        || lower.starts_with("mcp.")
        || lower.starts_with("remote.")
        || matches!(
            lower.as_str(),
            "files.autoguessencoding"
                | "task.allowautomatictasks"
                | "agent.always_allow_tool_actions"
                | "chat.tools.autoapprove"
                | "github.copilot.chat.agent.autofix"
                | "git.path"
                | "git.sshcommand"
                | "python.defaultinterpreterpath"
                | "rust-analyzer.server.path"
                | "eslint.runtime"
                | "typescript.tsdk"
                | "php.validate.executablepath"
                | "npm.scriptexploreraction"
        )
}

fn parse_jsonc_value(raw: &str) -> Result<Value, SurfaceError> {
    if raw.len() > MAX_VSCODE_IMPORT_BYTES {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("VS Code import exceeds {MAX_VSCODE_IMPORT_BYTES} bytes"),
        });
    }
    let _doc = JsoncDocument::parse(raw)
        .map_err(|e| SurfaceError::Platform(format!("invalid VS Code JSONC: {e}")))?;
    let stripped = JsoncDocument::strip_comments(raw)
        .map_err(|e| SurfaceError::Platform(format!("failed to strip JSONC comments: {e}")))?;
    serde_json::from_str::<Value>(&stripped)
        .map_err(|e| SurfaceError::Platform(format!("invalid VS Code JSON payload: {e}")))
}

/// Passively imports allowlisted VS Code editor settings while blocking unsafe keys.
pub fn import_vscode_settings_jsonc(raw: &str) -> Result<ImportedVsCodeSettings, SurfaceError> {
    let val = parse_jsonc_value(raw)?;
    let Some(map) = val.as_object() else {
        return Err(SurfaceError::Platform(
            "VS Code settings.json must be a JSON object".to_owned(),
        ));
    };
    if map.len() > MAX_SETTINGS_OBJECT_ENTRIES {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("VS Code settings.json exceeds {MAX_SETTINGS_OBJECT_ENTRIES} keys"),
        });
    }

    let mut out = ImportedVsCodeSettings::default();
    for (k, v) in map {
        if is_blocked_vscode_key(k) {
            push_bounded_key(&mut out.blocked_security_keys, k);
            continue;
        }
        match k.as_str() {
            "editor.tabSize" => {
                if let Some(n) = v.as_u64().and_then(|u| u32::try_from(u).ok()) {
                    out.tab_size = Some(n.clamp(1, 16));
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "editor.wordWrap" => {
                if let Some(s) = v.as_str()
                    && matches!(s, "off" | "on" | "wordWrapColumn" | "bounded")
                {
                    out.word_wrap = Some(s.to_owned());
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "editor.fontSize" => {
                if let Some(n) = v.as_u64().and_then(|u| u32::try_from(u).ok()) {
                    out.font_size = Some(n.clamp(6, 72));
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "editor.minimap.enabled" => {
                if let Some(b) = v.as_bool() {
                    out.minimap_enabled = Some(b);
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "editor.stickyScroll.enabled" => {
                if let Some(b) = v.as_bool() {
                    out.sticky_scroll_enabled = Some(b);
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "editor.bracketPairColorization.enabled" => {
                if let Some(b) = v.as_bool() {
                    out.bracket_colorization = Some(b);
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "files.autoSave" => {
                if let Some(s) = v.as_str()
                    && matches!(s, "off" | "afterDelay" | "onFocusChange" | "onWindowChange")
                {
                    out.auto_save = Some(s.to_owned());
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "files.autoSaveDelay" => {
                if let Some(n) = v.as_u64().and_then(|u| u32::try_from(u).ok()) {
                    out.auto_save_delay_ms = Some(n.clamp(100, 600_000));
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "workbench.colorTheme" => {
                if let Some(s) = v.as_str()
                    && !s.trim().is_empty()
                    && s.len() <= MAX_VSCODE_TOKEN_BYTES
                    && !s.chars().any(is_bidi_or_control)
                {
                    out.color_theme = Some(s.trim().to_owned());
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            "workbench.sideBar.location" => {
                if let Some(s) = v.as_str()
                    && (s.eq_ignore_ascii_case("left") || s.eq_ignore_ascii_case("right"))
                {
                    out.sidebar_right = Some(s.eq_ignore_ascii_case("right"));
                    out.imported_keys.push(k.clone());
                } else {
                    push_bounded_key(&mut out.skipped_keys, k);
                }
            }
            _ => push_bounded_key(&mut out.skipped_keys, k),
        }
    }
    Ok(out)
}

/// Imported VS Code keybinding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedVsCodeKeybinding {
    pub key: String,
    pub command: String,
    pub when: Option<String>,
    pub is_removal: bool,
}

/// Passively imports VS Code `keybindings.json` (JSONC) capped at [`MAX_IMPORTED_KEYBINDINGS`].
pub fn import_vscode_keybindings_jsonc(
    raw: &str,
) -> Result<Vec<ImportedVsCodeKeybinding>, SurfaceError> {
    let val = parse_jsonc_value(raw)?;
    let Some(arr) = val.as_array() else {
        return Err(SurfaceError::Platform(
            "VS Code keybindings.json must be a JSON array".to_owned(),
        ));
    };
    let mut out = Vec::new();
    for entry in arr.iter().take(MAX_IMPORTED_KEYBINDINGS) {
        let Some(raw_key) = entry.get("key").and_then(Value::as_str) else {
            continue;
        };
        let Some(raw_cmd) = entry.get("command").and_then(Value::as_str) else {
            continue;
        };
        let key = raw_key.trim();
        let (is_removal, cmd_trimmed) = match raw_cmd.trim().strip_prefix('-') {
            Some(c) => (true, c.trim()),
            None => (false, raw_cmd.trim()),
        };
        if key.is_empty()
            || cmd_trimmed.is_empty()
            || key.len() > MAX_VSCODE_TOKEN_BYTES
            || cmd_trimmed.len() > MAX_VSCODE_COMMAND_BYTES
            || key.chars().any(is_bidi_or_control)
            || cmd_trimmed.chars().any(is_bidi_or_control)
            || is_blocked_vscode_command(cmd_trimmed)
        {
            continue;
        }
        let when = match entry.get("when").and_then(Value::as_str) {
            Some(w) => {
                let wt = w.trim();
                if wt.is_empty() {
                    None
                } else if wt.len() > MAX_VSCODE_WHEN_BYTES || wt.chars().any(is_bidi_or_control) {
                    continue;
                } else {
                    Some(wt.to_owned())
                }
            }
            None => None,
        };
        out.push(ImportedVsCodeKeybinding {
            key: key.to_owned(),
            command: cmd_trimmed.to_owned(),
            when,
            is_removal,
        });
    }
    Ok(out)
}

/// Passive VS Code color theme imported as validated hex tokens only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedVsCodeTheme {
    pub name: String,
    pub is_dark: bool,
    pub colors: BTreeMap<String, String>,
    pub skipped_entries: usize,
}

fn is_valid_hex_color(s: &str) -> bool {
    let Some(hex) = s.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Passively imports color tokens from a VS Code JSONC theme file.
pub fn import_vscode_theme_jsonc(raw: &str) -> Result<ImportedVsCodeTheme, SurfaceError> {
    let val = parse_jsonc_value(raw)?;
    let Some(obj) = val.as_object() else {
        return Err(SurfaceError::Platform(
            "VS Code theme must be a JSON object".to_owned(),
        ));
    };
    let raw_name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Imported Theme");
    let clean_name = sanitize_vscode_token(raw_name, MAX_VSCODE_TOKEN_BYTES);
    let name = if clean_name.is_empty() {
        "Imported Theme".to_owned()
    } else {
        clean_name
    };
    let is_dark = obj
        .get("type")
        .and_then(Value::as_str)
        .is_none_or(|t| !t.eq_ignore_ascii_case("light"));
    let mut colors = BTreeMap::new();
    let mut skipped_entries = 0usize;
    if let Some(col_map) = obj.get("colors").and_then(Value::as_object) {
        for (k, v) in col_map {
            if colors.len() >= MAX_IMPORTED_THEME_COLORS {
                skipped_entries = skipped_entries.saturating_add(1);
                continue;
            }
            if is_safe_vscode_theme_color_key(k)
                && let Some(hex) = v.as_str()
                && is_valid_hex_color(hex)
            {
                colors.insert(k.clone(), hex.to_owned());
            } else {
                skipped_entries = skipped_entries.saturating_add(1);
            }
        }
    }
    Ok(ImportedVsCodeTheme {
        name,
        is_dark,
        colors,
        skipped_entries,
    })
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn workspace_override_blocks_case_variants_and_control_chars() {
        let mut model = SettingsSearchModel::new(vec![SettingSchemaItem {
            key: "custom.secretFlag".to_owned(),
            title: "Secret".to_owned(),
            description: "Sensitive".to_owned(),
            default_value: SettingValue::Bool(false),
            security_sensitive: true,
        }]);
        assert!(
            model
                .apply_override(
                    SettingScope::Workspace,
                    "SECURITY.workspace.trust",
                    SettingValue::Bool(false)
                )
                .is_err()
        );
        assert!(
            model
                .apply_override(
                    SettingScope::Workspace,
                    "Terminal.Integrated.Shell.linux",
                    SettingValue::Text("/bin/sh".to_owned())
                )
                .is_err()
        );
        assert!(
            model
                .apply_override(
                    SettingScope::Workspace,
                    "CUSTOM.SECRETFLAG",
                    SettingValue::Bool(true)
                )
                .is_err()
        );
        assert!(
            model
                .apply_override(
                    SettingScope::UserGlobal,
                    "editor.tabSize\u{E0041}",
                    SettingValue::Int(2)
                )
                .is_err()
        );
    }

    #[test]
    fn vscode_settings_importer_blocks_sandbox_policy_and_rejects_invisible_tags()
    -> Result<(), SurfaceError> {
        let jsonc = format!(
            r#"{{
                "SANDBOX.mode": "off",
                "Policy.bypass": true,
                "workbench.startupEditor": "none",
                "workbench.colorTheme": "Yantra{}{}Dark"
            }}"#,
            '\u{200B}', '\u{E0041}',
        );
        let imported = import_vscode_settings_jsonc(&jsonc)?;
        assert_eq!(imported.blocked_security_keys.len(), 3);
        assert_eq!(imported.color_theme, None);
        assert!(
            imported
                .skipped_keys
                .iter()
                .any(|k| k == "workbench.colorTheme")
        );
        Ok(())
    }
}
