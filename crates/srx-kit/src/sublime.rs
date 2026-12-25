//! Passive one-way JSON/JSONC Sublime Text importers (`FF-176`).
//!
//! Imports `.sublime-keymap`, `.sublime-project`, and `.sublime-macro` strictly on explicit
//! user action. Rejects oversized/deep inputs, blocks `SafetyCapsuleLock` overrides, filters
//! sensitive/protected project folders through `srx-policy`, ignores `build_systems`, and
//! isolates unsupported commands inside [`ImportReport`].

use crate::overlay::{KeybindingRule, SafetyCapsuleLock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_editor::{DeclarativeMacro, EditorMacroOp, JsoncDocument, MAX_MACRO_STEPS};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Maximum input bytes accepted by passive Sublime JSON/JSONC importers (`1 MiB`).
pub const MAX_SUBLIME_IMPORT_BYTES: usize = 1024 * 1024;

/// Maximum JSON nesting depth permitted during Sublime import.
pub const MAX_SUBLIME_JSON_DEPTH: usize = 16;

/// Maximum array/object entries permitted during Sublime import.
pub const MAX_SUBLIME_ENTRIES: usize = 2_048;

const MAX_SUBLIME_PATH_BYTES: usize = 1_024;
const MAX_SUBLIME_MACRO_NAME_BYTES: usize = 128;
const MAX_SUBLIME_INSERT_BYTES: usize = 64 * 1024;

fn has_unsafe_sublime_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{17B4}'
                    | '\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

fn is_sensitive_segment_path(path_str: &str) -> bool {
    let normalized = path_str.replace('\\', "/");
    if srx_policy::is_sensitive_search_path(&normalized)
        || srx_policy::is_protected_path(&normalized)
    {
        return true;
    }
    normalized.split('/').any(|seg| {
        let low = seg.to_ascii_lowercase();
        matches!(
            low.as_str(),
            ".ssh" | ".git" | ".gnupg" | ".aws" | ".kube" | ".env" | "id_rsa" | "id_ed25519"
        ) || low.starts_with(".env.")
    })
}

fn is_valid_setting_value(key: &str, val: &Value) -> bool {
    match key {
        "tab_size" => val.as_u64().is_some_and(|n| (1..=16).contains(&n)),
        "font_size" => val.as_u64().is_some_and(|n| (6..=72).contains(&n)),
        "translate_tabs_to_spaces"
        | "word_wrap"
        | "draw_minimap_border"
        | "trim_trailing_white_space_on_save" => val.is_boolean(),
        "rulers" => val.as_array().is_some_and(|arr| {
            arr.len() <= 16
                && arr
                    .iter()
                    .all(|v| v.as_u64().is_some_and(|n| (1..=512).contains(&n)))
        }),
        _ => false,
    }
}

/// Structured outcome summary returned by every passive Sublime importer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported_count: u32,
    pub skipped_commands: Vec<String>,
    pub rejected_paths: Vec<String>,
    pub blocked_safety_chords: Vec<String>,
}

/// Errors emitted by passive Sublime JSON/JSONC importers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SublimeImportError {
    #[error("sublime import exceeds maximum size ({limit} bytes)")]
    TooLarge { limit: usize },
    #[error("sublime import exceeds maximum nesting depth ({limit})")]
    DepthExceeded { limit: usize },
    #[error("sublime import parse error: {0}")]
    Parse(String),
    #[error("sublime import I/O error: {0}")]
    Io(String),
}

fn parse_bounded_jsonc(raw: &str) -> Result<Value, SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let _doc = JsoncDocument::parse(raw)
        .map_err(|e| SublimeImportError::Parse(format!("invalid JSONC: {e}")))?;
    let stripped = JsoncDocument::strip_comments(raw)
        .map_err(|e| SublimeImportError::Parse(format!("comment strip failed: {e}")))?;
    let value: Value =
        serde_json::from_str(&stripped).map_err(|e| SublimeImportError::Parse(e.to_string()))?;
    if json_depth(&value) > MAX_SUBLIME_JSON_DEPTH {
        return Err(SublimeImportError::DepthExceeded {
            limit: MAX_SUBLIME_JSON_DEPTH,
        });
    }
    Ok(value)
}

fn json_depth(val: &Value) -> usize {
    match val {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn map_sublime_command(cmd: &str) -> Option<&'static str> {
    match cmd {
        "find_under_expand" => Some("editor.add_next_match"),
        "find_under_expand_skip" => Some("editor.skip_next_match"),
        "find_all_under" => Some("editor.select_all_matches"),
        "soft_undo" => Some("editor.soft_undo"),
        "soft_redo" => Some("editor.soft_redo"),
        "split_selection_into_lines" => Some("editor.split_selection_into_lines"),
        "show_overlay" => Some("goto.anything"),
        "show_panel" => Some("find.in_files"),
        "toggle_bookmark" => Some("editor.toggle_bookmark"),
        "next_bookmark" => Some("editor.next_bookmark"),
        "prev_bookmark" => Some("editor.prev_bookmark"),
        "reindent" => Some("editor.reindent"),
        "wrap_lines" => Some("editor.wrap_paragraph"),
        "permute_lines" => Some("editor.permute_lines"),
        "toggle_distraction_free" => Some("view.distraction_free"),
        _ => None,
    }
}

fn normalize_sublime_chord(raw: &str) -> String {
    let mut parts = Vec::new();
    for step in raw.split_whitespace() {
        let tokens: Vec<String> = step
            .split('+')
            .filter(|t| !t.is_empty())
            .map(|tok| match tok.to_ascii_lowercase().as_str() {
                "super" | "primary" | "cmd" | "meta" => "Primary".to_owned(),
                "ctrl" | "control" => "Ctrl".to_owned(),
                "alt" | "option" => "Alt".to_owned(),
                "shift" => "Shift".to_owned(),
                "escape" | "esc" => "Esc".to_owned(),
                _ => tok.to_owned(),
            })
            .collect();
        if !tokens.is_empty() {
            parts.push(tokens.join("+"));
        }
    }
    parts.join(" ")
}

/// Passively imports allowlisted `.sublime-keymap` JSONC entries.
pub fn import_sublime_keymap_jsonc(
    raw: &str,
) -> Result<(Vec<KeybindingRule>, ImportReport), SublimeImportError> {
    let val = parse_bounded_jsonc(raw)?;
    let Some(items) = val.as_array() else {
        return Err(SublimeImportError::Parse(
            ".sublime-keymap root must be a JSON array".to_owned(),
        ));
    };
    let mut rules = Vec::new();
    let mut report = ImportReport::default();

    for entry in items.iter().take(MAX_SUBLIME_ENTRIES) {
        let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
            continue;
        };
        let Some(keys) = entry.get("keys").and_then(Value::as_array) else {
            continue;
        };
        if has_unsafe_sublime_chars(cmd) {
            report.skipped_commands.push("invalid-command".to_owned());
            continue;
        }
        let raw_chord = keys
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        if raw_chord.len() > 128 || has_unsafe_sublime_chars(&raw_chord) {
            report
                .blocked_safety_chords
                .push("invalid-chord".to_owned());
            continue;
        }
        let chord = normalize_sublime_chord(&raw_chord);
        if chord.is_empty() {
            continue;
        }
        if SafetyCapsuleLock::is_reserved_safety_chord(&chord) {
            report.blocked_safety_chords.push(chord);
            continue;
        }
        let Some(mapped) = map_sublime_command(cmd) else {
            report.skipped_commands.push(cmd.to_owned());
            continue;
        };
        rules.push(KeybindingRule {
            chord,
            mode: None,
            when: None,
            command_id: mapped.to_owned(),
        });
        report.imported_count = report.imported_count.saturating_add(1);
    }

    Ok((rules, report))
}

fn is_security_sensitive_setting(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("sandbox")
        || lower.contains("security")
        || lower.contains("exec")
        || lower.contains("build")
        || lower.contains("env")
        || lower.contains("plugin")
        || lower.contains("telemetry")
}

/// Return tuple for [`import_sublime_project_jsonc`].
pub type ImportedSublimeProject = (Vec<String>, BTreeMap<String, Value>, ImportReport);

/// Passively imports safe folders and editor preferences from `.sublime-project` JSONC.
///
/// Ignores `build_systems`. Rejects sensitive/protected paths and requires `allow_external_roots`
/// for folders outside `project_root`.
pub fn import_sublime_project_jsonc(
    raw: &str,
    project_root: &str,
    allow_external_roots: bool,
) -> Result<ImportedSublimeProject, SublimeImportError> {
    let val = parse_bounded_jsonc(raw)?;
    let Some(obj) = val.as_object() else {
        return Err(SublimeImportError::Parse(
            ".sublime-project root must be a JSON object".to_owned(),
        ));
    };
    let mut folders = Vec::new();
    let mut settings = BTreeMap::new();
    let mut report = ImportReport::default();

    if obj.contains_key("build_systems") {
        report.skipped_commands.push("build_systems".to_owned());
    }

    let root_norm = Path::new(project_root);
    if let Some(arr) = obj.get("folders").and_then(Value::as_array) {
        for item in arr.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(path_str) = item.get("path").and_then(Value::as_str) else {
                continue;
            };
            if path_str.is_empty()
                || path_str.len() > MAX_SUBLIME_PATH_BYTES
                || path_str.trim() != path_str
                || has_unsafe_sublime_chars(path_str)
            {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            let bytes = path_str.as_bytes();
            let has_drive_prefix =
                bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            let is_abs_like = Path::new(path_str).is_absolute()
                || path_str.starts_with('/')
                || path_str.starts_with('\\')
                || has_drive_prefix;
            let is_external = path_str.split(['/', '\\']).any(|seg| seg == "..")
                || (is_abs_like && !Path::new(path_str).starts_with(root_norm));
            if is_external && !allow_external_roots {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            if is_sensitive_segment_path(path_str) {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            folders.push(path_str.to_owned());
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    if let Some(map) = obj.get("settings").and_then(Value::as_object) {
        for (k, v) in map.iter().take(MAX_SUBLIME_ENTRIES) {
            if is_security_sensitive_setting(k) {
                report.skipped_commands.push(format!("setting:{k}"));
                continue;
            }
            if is_valid_setting_value(k, v) {
                settings.insert(k.clone(), v.clone());
                report.imported_count = report.imported_count.saturating_add(1);
            } else {
                report.skipped_commands.push(format!("setting:{k}"));
            }
        }
    }

    Ok((folders, settings, report))
}

/// Passively imports allowlisted `.sublime-macro` steps into a closed [`DeclarativeMacro`].
pub fn import_sublime_macro_jsonc(
    raw: &str,
    name: &str,
) -> Result<(DeclarativeMacro, ImportReport), SublimeImportError> {
    if name.is_empty()
        || name.len() > MAX_SUBLIME_MACRO_NAME_BYTES
        || name.trim() != name
        || has_unsafe_sublime_chars(name)
    {
        return Err(SublimeImportError::Parse("invalid macro name".to_owned()));
    }
    let val = parse_bounded_jsonc(raw)?;
    let Some(items) = val.as_array() else {
        return Err(SublimeImportError::Parse(
            ".sublime-macro root must be a JSON array".to_owned(),
        ));
    };
    let mut steps = Vec::new();
    let mut report = ImportReport::default();
    let mut total_insert_bytes = 0usize;

    for entry in items.iter().take(MAX_MACRO_STEPS.min(MAX_SUBLIME_ENTRIES)) {
        let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
            continue;
        };
        let op = match cmd {
            "insert" => entry
                .get("args")
                .and_then(|a| a.get("characters"))
                .and_then(Value::as_str)
                .and_then(|s| {
                    let next = total_insert_bytes.saturating_add(s.len());
                    if next > MAX_SUBLIME_INSERT_BYTES {
                        None
                    } else {
                        total_insert_bytes = next;
                        Some(EditorMacroOp::InsertText { text: s.to_owned() })
                    }
                }),
            "find_under_expand" => Some(EditorMacroOp::AddNextMatch),
            "find_under_expand_skip" => Some(EditorMacroOp::SkipNextMatch),
            "find_all_under" => Some(EditorMacroOp::SelectAllMatches),
            "toggle_bookmark" => Some(EditorMacroOp::ToggleBookmark),
            "find_next" => Some(EditorMacroOp::FindNext),
            "find_prev" => Some(EditorMacroOp::FindPrev),
            "reindent" => Some(EditorMacroOp::Reindent),
            _ => None,
        };
        if let Some(op) = op {
            steps.push(op);
            report.imported_count = report.imported_count.saturating_add(1);
        } else {
            report.skipped_commands.push(cmd.to_owned());
        }
    }

    Ok((
        DeclarativeMacro {
            name: name.to_owned(),
            steps,
        },
        report,
    ))
}

/// Renders imported keybindings and preferences as `<config_dir>/sublime.toml`.
pub fn render_imported_sublime_toml(
    rules: &[KeybindingRule],
    settings: &BTreeMap<String, Value>,
) -> String {
    let mut out = String::from(
        "# Generated by passive Sublime importer (loaded below UserGlobal).\n\n[settings]\n",
    );
    for (k, v) in settings {
        out.push_str(&format!("{k} = {v}\n"));
    }
    for rule in rules {
        out.push_str(&format!(
            "\n[[keybindings]]\nchord = {:?}\ncommand = {:?}\n",
            rule.chord, rule.command_id
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keymap_importer_blocks_safety_chords_and_isolates_unknown() {
        let raw = r#"[
            // comment
            { "keys": ["super+d"], "command": "find_under_expand" },
            { "keys": ["alt+a"], "command": "find_under_expand" },
            { "keys": ["ctrl+x"], "command": "run_arbitrary_plugin" }
        ]"#;
        let (rules, report) = match import_sublime_keymap_jsonc(raw) {
            Ok(v) => v,
            Err(err) => panic!("import failed: {err}"),
        };
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.add_next_match");
        assert_eq!(report.blocked_safety_chords.len(), 1);
        assert_eq!(report.skipped_commands, vec!["run_arbitrary_plugin"]);
    }

    #[test]
    fn project_importer_rejects_sensitive_and_external_folders_and_build_systems() {
        let raw = r#"{
            "folders": [
                { "path": "src" },
                { "path": ".ssh" },
                { "path": "../outside-repo" }
            ],
            "settings": { "tab_size": 4, "exec_timeout": 1 },
            "build_systems": [{ "name": "evil", "cmd": ["sh"] }]
        }"#;
        let (folders, settings, report) = match import_sublime_project_jsonc(raw, "/ws/app", false)
        {
            Ok(v) => v,
            Err(err) => panic!("import failed: {err}"),
        };
        assert_eq!(folders, vec!["src"]);
        assert_eq!(report.rejected_paths, vec![".ssh", "../outside-repo"]);
        assert!(settings.contains_key("tab_size"));
        assert!(!settings.contains_key("exec_timeout"));
        assert!(
            report
                .skipped_commands
                .contains(&"build_systems".to_owned())
        );
    }

    #[test]
    fn hardens_uppercase_safety_chords_backslash_sensitive_paths_and_setting_types() {
        let keymap = r#"[
            { "keys": ["OPTION+A"], "command": "find_under_expand" },
            { "keys": ["ESCAPE"], "command": "find_under_expand" }
        ]"#;
        let (rules, rep) = match import_sublime_keymap_jsonc(keymap) {
            Ok(v) => v,
            Err(err) => panic!("keymap failed: {err}"),
        };
        assert!(rules.is_empty());
        assert_eq!(rep.blocked_safety_chords.len(), 2);

        let proj = r#"{
            "folders": [
                { "path": "C:\\Users\\alice\\.ssh" },
                { "path": "sub\\.env.local" }
            ],
            "settings": { "tab_size": "4\n[evil]", "word_wrap": true }
        }"#;
        let (folders, settings, prep) = match import_sublime_project_jsonc(proj, "/ws/app", true) {
            Ok(v) => v,
            Err(err) => panic!("proj failed: {err}"),
        };
        assert!(folders.is_empty());
        assert_eq!(prep.rejected_paths.len(), 2);
        assert!(!settings.contains_key("tab_size"));
        assert!(settings.contains_key("word_wrap"));

        assert!(import_sublime_macro_jsonc("[]", "bad\u{202E}").is_err());
    }
}
