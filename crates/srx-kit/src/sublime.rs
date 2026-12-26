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

/// Maximum UTF-8 bytes accepted in a single `.sublime-snippet` `<content>` body (`64 KiB`).
pub const MAX_SUBLIME_SNIPPET_CONTENT_BYTES: usize = 64 * 1024;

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

fn is_sensitive_external_path(path_str: &str) -> bool {
    let lower = path_str.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('/');
    if trimmed == "etc/shadow"
        || trimmed.starts_with("etc/shadow/")
        || trimmed == "etc/passwd"
        || trimmed.starts_with("etc/passwd/")
    {
        return true;
    }
    let segs: Vec<&str> = lower
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in &segs {
        if matches!(
            *seg,
            ".git"
                | ".ssh"
                | ".gnupg"
                | ".aws"
                | ".kube"
                | ".srx"
                | ".env"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
        ) || seg.starts_with(".env.")
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg.ends_with(".kdbx")
        {
            return true;
        }
    }
    false
}

fn is_valid_sublime_setting(key: &str, v: &Value) -> bool {
    match key {
        "tab_size" => v.as_u64().is_some_and(|n| (1..=16).contains(&n)),
        "font_size" => v
            .as_f64()
            .is_some_and(|f| f.is_finite() && (6.0..=96.0).contains(&f)),
        "translate_tabs_to_spaces"
        | "draw_minimap_border"
        | "trim_trailing_white_space_on_save" => v.is_boolean(),
        "word_wrap" => v.is_boolean() || v.as_str() == Some("auto"),
        "rulers" => v.as_array().is_some_and(|arr| {
            arr.len() <= 32
                && arr
                    .iter()
                    .all(|item| item.as_u64().is_some_and(|n| (1..=500).contains(&n)))
        }),
        _ => false,
    }
}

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
            if path_str.trim().is_empty()
                || path_str.len() > MAX_SUBLIME_PATH_BYTES
                || path_str.trim() != path_str
                || path_str.contains('\0')
                || path_str.contains('\\')
                || path_str.contains(':')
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
            if is_sensitive_external_path(path_str) || is_sensitive_segment_path(path_str) {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            folders.push(path_str.to_owned());
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    if let Some(map) = obj.get("settings").and_then(Value::as_object) {
        for (k, v) in map.iter().take(MAX_SUBLIME_ENTRIES) {
            if is_security_sensitive_setting(k) || !is_valid_sublime_setting(k, v) {
                report.skipped_commands.push(format!("setting:{k}"));
                continue;
            }
            settings.insert(k.clone(), v.clone());
            report.imported_count = report.imported_count.saturating_add(1);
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
                .filter(|s| {
                    s.len() <= MAX_SUBLIME_SNIPPET_CONTENT_BYTES && !contains_forbidden_body_char(s)
                })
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
            name: sanitize_metadata_line(name, 128),
            steps,
        },
        report,
    ))
}

/// Passively imported `.sublime-snippet` definition (zero DTD/XXE/entity expansion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeSnippet {
    pub content: String,
    pub tab_trigger: String,
    pub scope: Option<String>,
    pub description: Option<String>,
}

impl SublimeSnippet {
    /// Converts this imported Sublime snippet into a shared [`crate::ZedSnippetEntry`].
    #[must_use]
    pub fn to_zed_snippet_entry(&self) -> crate::ZedSnippetEntry {
        crate::ZedSnippetEntry {
            name: self
                .description
                .clone()
                .unwrap_or_else(|| self.tab_trigger.clone()),
            prefixes: vec![self.tab_trigger.clone()],
            body: self.content.clone(),
            description: self.description.clone(),
        }
    }
}

/// One scoped syntax rule inside a passively imported `.sublime-color-scheme`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeColorRule {
    pub name: Option<String>,
    pub scope: String,
    pub foreground: Option<String>,
    pub background: Option<String>,
    pub font_style: Option<String>,
}

/// Passively imported `.sublime-color-scheme` JSONC palette and rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeColorScheme {
    pub name: String,
    pub variables: BTreeMap<String, String>,
    pub globals: BTreeMap<String, String>,
    pub rules: Vec<SublimeColorRule>,
    /// `true` when both `globals.foreground` and `globals.background` exist and pass WCAG AA (`>= 4.5`).
    pub wcag_aa_globals_ok: Option<bool>,
}

impl SublimeColorScheme {
    /// Returns `(foreground_rgb, background_rgb)` only when WCAG AA globals pass (`>= 4.5`).
    #[must_use]
    pub fn verified_canvas_rgb(&self) -> Option<([u8; 3], [u8; 3])> {
        if self.wcag_aa_globals_ok != Some(true) {
            return None;
        }
        let fg = self
            .globals
            .get("foreground")
            .and_then(|s| parse_rgb_triplet(s))?;
        let bg = self
            .globals
            .get("background")
            .and_then(|s| parse_rgb_triplet(s))?;
        Some(([fg.r, fg.g, fg.b], [bg.r, bg.g, bg.b]))
    }
}

/// Parsed `<config_dir>/sublime.toml` bundle with re-validated safety and WCAG guards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedSublimeBundle {
    pub keybindings: Vec<KeybindingRule>,
    pub settings: BTreeMap<String, Value>,
    pub snippets: Vec<SublimeSnippet>,
    pub color_schemes: Vec<SublimeColorScheme>,
}

fn toml_scalar_to_json(val: &toml_edit::Value) -> Option<Value> {
    if let Some(b) = val.as_bool() {
        Some(Value::Bool(b))
    } else if let Some(i) = val.as_integer() {
        Some(Value::from(i))
    } else if let Some(f) = val.as_float() {
        serde_json::Number::from_f64(f).map(Value::Number)
    } else {
        val.as_str().map(|s| Value::String(s.to_owned()))
    }
}

/// Parses `<config_dir>/sublime.toml` and re-applies `SafetyCapsuleLock` and WCAG AA guards.
pub fn parse_imported_sublime_bundle_toml(
    raw: &str,
) -> Result<ImportedSublimeBundle, SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| SublimeImportError::Parse(e.to_string()))?;

    let mut bundle = ImportedSublimeBundle::default();

    if let Some(settings_tbl) = doc.get("settings").and_then(toml_edit::Item::as_table) {
        for (k, item) in settings_tbl.iter().take(MAX_SUBLIME_ENTRIES) {
            let key = sanitize_metadata_line(k, 128);
            if key.is_empty() {
                continue;
            }
            let Some(val) = item.as_value() else {
                continue;
            };
            let json_val = if let Some(arr) = val.as_array() {
                let elems: Vec<Value> = arr
                    .iter()
                    .take(MAX_SUBLIME_ENTRIES)
                    .filter_map(toml_scalar_to_json)
                    .collect();
                Value::Array(elems)
            } else if let Some(scalar) = toml_scalar_to_json(val) {
                scalar
            } else {
                continue;
            };
            bundle.settings.insert(key, json_val);
        }
    }

    if let Some(kb_list) = doc
        .get("keybindings")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in kb_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_chord) = tbl.get("chord").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let Some(raw_cmd) = tbl.get("command").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let chord = sanitize_metadata_line(&normalize_sublime_chord(raw_chord), 128);
            let command_id = sanitize_metadata_line(raw_cmd, 128);
            if chord.is_empty() || command_id.is_empty() {
                continue;
            }
            if SafetyCapsuleLock::is_reserved_safety_chord(raw_chord)
                || SafetyCapsuleLock::is_reserved_safety_chord(&chord)
            {
                continue;
            }
            bundle.keybindings.push(KeybindingRule {
                chord,
                mode: None,
                when: None,
                command_id,
            });
        }
    }

    if let Some(snip_list) = doc
        .get("snippets")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in snip_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_trigger) = tbl.get("tab_trigger").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let Some(raw_content) = tbl.get("content").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let tab_trigger = sanitize_metadata_line(raw_trigger, 64);
            if tab_trigger.is_empty()
                || raw_content.is_empty()
                || raw_content.len() > MAX_SUBLIME_SNIPPET_CONTENT_BYTES
                || contains_forbidden_body_char(raw_content)
            {
                continue;
            }
            let scope = tbl
                .get("scope")
                .and_then(toml_edit::Item::as_str)
                .map(|s| sanitize_metadata_line(s, 128))
                .filter(|s| !s.is_empty());
            let description = tbl
                .get("description")
                .and_then(toml_edit::Item::as_str)
                .map(|s| sanitize_metadata_line(s, 256))
                .filter(|s| !s.is_empty());
            bundle.snippets.push(SublimeSnippet {
                content: raw_content.to_owned(),
                tab_trigger,
                scope,
                description,
            });
        }
    }

    if let Some(scheme_list) = doc
        .get("color_schemes")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in scheme_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_name) = tbl.get("name").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let name = sanitize_metadata_line(raw_name, 128);
            if name.is_empty() {
                continue;
            }
            let mut globals = BTreeMap::new();
            if let Some(globals_tbl) = tbl.get("globals").and_then(toml_edit::Item::as_table) {
                for (k, item) in globals_tbl.iter().take(MAX_SUBLIME_ENTRIES) {
                    let key = sanitize_metadata_line(k, 64);
                    if key.is_empty() {
                        continue;
                    }
                    if let Some(val_str) = item.as_str()
                        && let Some(hex) = normalize_hex_color(val_str)
                    {
                        globals.insert(key, hex);
                    }
                }
            }
            let wcag_aa_globals_ok = match (globals.get("foreground"), globals.get("background")) {
                (Some(fg), Some(bg)) => match (parse_rgb_triplet(fg), parse_rgb_triplet(bg)) {
                    (Some(fg_rgb), Some(bg_rgb)) => {
                        Some(srx_icons::palette::contrast_ratio(fg_rgb, bg_rgb) >= 4.5)
                    }
                    _ => None,
                },
                _ => None,
            };
            bundle.color_schemes.push(SublimeColorScheme {
                name,
                variables: BTreeMap::new(),
                globals,
                rules: Vec::new(),
                wcag_aa_globals_ok,
            });
        }
    }

    Ok(bundle)
}

fn is_forbidden_control_or_bidi(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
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
}

fn contains_forbidden_body_char(s: &str) -> bool {
    s.chars()
        .any(|ch| !matches!(ch, '\n' | '\r' | '\t') && is_forbidden_control_or_bidi(ch))
}

fn sanitize_metadata_line(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if is_forbidden_control_or_bidi(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_xml_basic_entities(raw: &str) -> Result<String, SublimeImportError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        let Some(semi) = after.find(';') else {
            return Err(SublimeImportError::Parse(
                "unterminated XML entity reference".to_owned(),
            ));
        };
        let entity = &after[..semi];
        match entity {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                return Err(SublimeImportError::Parse(format!(
                    "unsupported XML entity `&{other};`"
                )));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn find_outside_cdata(haystack: &str, needle: &str) -> Option<usize> {
    let mut pos = 0usize;
    while pos < haystack.len() {
        let rest = &haystack[pos..];
        let next_cdata = rest.find("<![CDATA[");
        let next_needle = rest.find(needle);
        match (next_cdata, next_needle) {
            (Some(c), Some(n)) if n < c => return Some(pos + n),
            (None, Some(n)) => return Some(pos + n),
            (Some(c), _) => {
                let after = pos + c + "<![CDATA[".len();
                let end = haystack[after..].find("]]>")?;
                pos = after + end + 3;
            }
            (None, None) => return None,
        }
    }
    None
}

fn count_tags_outside_cdata(haystack: &str) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < haystack.len() {
        let rest = &haystack[pos..];
        if let Some(c) = rest.find("<![CDATA[") {
            count += rest[..c].matches('<').count();
            let after = pos + c + "<![CDATA[".len();
            if let Some(end) = haystack[after..].find("]]>") {
                pos = after + end + 3;
            } else {
                return count + haystack[after..].matches('<').count();
            }
        } else {
            count += rest.matches('<').count();
            break;
        }
    }
    count
}

fn extract_xml_tag_body<'a>(
    xml: &'a str,
    tag: &str,
) -> Result<Option<&'a str>, SublimeImportError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(start) = find_outside_cdata(xml, &open) else {
        return Ok(None);
    };
    let after_open = &xml[start + open.len()..];
    let Some(end) = find_outside_cdata(after_open, &close) else {
        return Err(SublimeImportError::Parse(format!(
            "unclosed <{tag}> element"
        )));
    };
    let trailing = &after_open[end + close.len()..];
    if find_outside_cdata(trailing, &open).is_some() {
        return Err(SublimeImportError::Parse(format!(
            "duplicate <{tag}> element"
        )));
    }
    Ok(Some(&after_open[..end]))
}

fn decode_snippet_content(raw_body: &str) -> Result<String, SublimeImportError> {
    let trimmed = raw_body.trim();
    let inner = if let Some(after_start) = trimmed.strip_prefix("<![CDATA[") {
        let Some(end) = after_start.find("]]>") else {
            return Err(SublimeImportError::Parse(
                "unterminated CDATA section".to_owned(),
            ));
        };
        if !after_start[end + 3..].trim().is_empty() {
            return Err(SublimeImportError::Parse(
                "unexpected trailing content after CDATA".to_owned(),
            ));
        }
        after_start[..end].to_owned()
    } else {
        decode_xml_basic_entities(trimmed)?
    };
    if inner.is_empty() {
        return Err(SublimeImportError::Parse(
            "snippet <content> must not be empty".to_owned(),
        ));
    }
    if inner.len() > MAX_SUBLIME_SNIPPET_CONTENT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_SNIPPET_CONTENT_BYTES,
        });
    }
    if contains_forbidden_body_char(&inner) {
        return Err(SublimeImportError::Parse(
            "snippet <content> contains forbidden control, BiDi, or invisible characters"
                .to_owned(),
        ));
    }
    Ok(inner)
}

fn validate_xml_processing_instructions(raw: &str) -> Result<(), SublimeImportError> {
    let mut pos = 0usize;
    let mut seen_decl = false;
    while pos < raw.len() {
        let rest = &raw[pos..];
        let next_cdata = rest.find("<![CDATA[");
        let next_pi = rest.find("<?");
        match (next_cdata, next_pi) {
            (Some(c), Some(p)) if c < p => {
                let after = pos + c + "<![CDATA[".len();
                let end = raw[after..].find("]]>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated CDATA section".to_owned())
                })?;
                pos = after + end + 3;
            }
            (_, Some(p)) => {
                let abs = pos + p;
                let before = raw[..abs].trim();
                let after = &raw[abs..];
                let is_xml_decl = after.len() >= 6
                    && after[..5].eq_ignore_ascii_case("<?xml")
                    && after.as_bytes()[5].is_ascii_whitespace();
                if seen_decl || !before.is_empty() || !is_xml_decl {
                    return Err(SublimeImportError::Parse(
                        "forbidden XML processing instruction".to_owned(),
                    ));
                }
                let close = after.find("?>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated XML declaration".to_owned())
                })?;
                seen_decl = true;
                pos = abs + close + 2;
            }
            (Some(c), None) => {
                let after = pos + c + "<![CDATA[".len();
                let end = raw[after..].find("]]>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated CDATA section".to_owned())
                })?;
                pos = after + end + 3;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

/// Passively imports a `.sublime-snippet` XML document without DTD, XXE, or entity expansion.
pub fn import_sublime_snippet_xml(
    raw: &str,
) -> Result<(SublimeSnippet, ImportReport), SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let upper = raw.to_ascii_uppercase();
    for forbidden in [
        "<!DOCTYPE",
        "<!ENTITY",
        "<?XML-STYLESHEET",
        "<!ELEMENT",
        "<!ATTLIST",
        "<!NOTATION",
    ] {
        if upper.contains(forbidden) {
            return Err(SublimeImportError::Parse(format!(
                "forbidden XML construct `{forbidden}`"
            )));
        }
    }
    validate_xml_processing_instructions(raw)?;
    let Some(snippet_body) = extract_xml_tag_body(raw, "snippet")? else {
        return Err(SublimeImportError::Parse(
            "missing <snippet> root element".to_owned(),
        ));
    };
    // Reject unexpected excessive tag nesting outside CDATA sections inside <snippet>.
    let max_depth = count_tags_outside_cdata(snippet_body);
    if max_depth > MAX_SUBLIME_JSON_DEPTH * 2 {
        return Err(SublimeImportError::DepthExceeded {
            limit: MAX_SUBLIME_JSON_DEPTH,
        });
    }
    let Some(raw_content) = extract_xml_tag_body(snippet_body, "content")? else {
        return Err(SublimeImportError::Parse(
            "missing <content> element".to_owned(),
        ));
    };
    let content = decode_snippet_content(raw_content)?;
    let Some(raw_trigger) = extract_xml_tag_body(snippet_body, "tabTrigger")? else {
        return Err(SublimeImportError::Parse(
            "missing <tabTrigger> element".to_owned(),
        ));
    };
    let tab_trigger = sanitize_metadata_line(&decode_xml_basic_entities(raw_trigger)?, 128);
    if tab_trigger.is_empty() {
        return Err(SublimeImportError::Parse(
            "snippet <tabTrigger> must not be empty".to_owned(),
        ));
    }
    let scope = match extract_xml_tag_body(snippet_body, "scope")? {
        Some(s) => {
            let clean = sanitize_metadata_line(&decode_xml_basic_entities(s)?, 256);
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };
    let description = match extract_xml_tag_body(snippet_body, "description")? {
        Some(d) => {
            let clean = sanitize_metadata_line(&decode_xml_basic_entities(d)?, 256);
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };

    let report = ImportReport {
        imported_count: 1,
        ..ImportReport::default()
    };
    Ok((
        SublimeSnippet {
            content,
            tab_trigger,
            scope,
            description,
        },
        report,
    ))
}

fn normalize_hex_color(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    match lower.len() {
        3 => {
            let mut out = String::with_capacity(7);
            out.push('#');
            for ch in lower.chars() {
                out.push(ch);
                out.push(ch);
            }
            Some(out)
        }
        6 | 8 => Some(format!("#{lower}")),
        _ => None,
    }
}

fn parse_rgb_triplet(hex: &str) -> Option<srx_icons::palette::Rgb> {
    let h = hex.strip_prefix('#')?;
    if h.len() != 6 && h.len() != 8 {
        return None;
    }
    let r = u8::from_str_radix(&h[0..2], 16).ok()?;
    let g = u8::from_str_radix(&h[2..4], 16).ok()?;
    let b = u8::from_str_radix(&h[4..6], 16).ok()?;
    Some(srx_icons::palette::Rgb { r, g, b })
}

fn resolve_scheme_color(raw: &str, variables: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex) = normalize_hex_color(trimmed) {
        return Some(hex);
    }
    let inner = trimmed.strip_prefix("var(")?.strip_suffix(')')?.trim();
    // Single-pass lookup prevents recursive variable cycles.
    variables.get(inner).cloned()
}

fn sanitize_font_style(raw: &str) -> Option<String> {
    let allowed = raw
        .split_whitespace()
        .filter(|tok| matches!(*tok, "bold" | "italic" | "underline" | "stippled_underline"))
        .collect::<Vec<_>>();
    (!allowed.is_empty()).then(|| allowed.join(" "))
}

/// Passively imports a `.sublime-color-scheme` JSONC file with strict hex validation and WCAG AA check.
pub fn import_sublime_color_scheme_jsonc(
    raw: &str,
) -> Result<(SublimeColorScheme, ImportReport), SublimeImportError> {
    let value = parse_bounded_jsonc(raw)?;
    let Some(obj) = value.as_object() else {
        return Err(SublimeImportError::Parse(
            "color scheme root must be a JSON object".to_owned(),
        ));
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(|s| sanitize_metadata_line(s, 128))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Imported Sublime Scheme".to_owned());

    let mut report = ImportReport::default();
    let mut variables = BTreeMap::new();
    if let Some(vars_obj) = obj.get("variables").and_then(Value::as_object) {
        for (k, v) in vars_obj.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(val_str) = v.as_str() else {
                report.skipped_commands.push(format!("variable:{k}"));
                continue;
            };
            let clean_k = sanitize_metadata_line(k, 64);
            if clean_k.is_empty() {
                report.skipped_commands.push(format!("variable:{k}"));
                continue;
            }
            if let Some(hex) = normalize_hex_color(val_str) {
                variables.insert(clean_k, hex);
            } else {
                report.skipped_commands.push(format!("variable:{k}"));
            }
        }
    }

    let mut globals = BTreeMap::new();
    if let Some(globals_obj) = obj.get("globals").and_then(Value::as_object) {
        for (k, v) in globals_obj.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(val_str) = v.as_str() else {
                report.skipped_commands.push(format!("global:{k}"));
                continue;
            };
            let clean_k = sanitize_metadata_line(k, 64);
            if clean_k.is_empty() {
                report.skipped_commands.push(format!("global:{k}"));
                continue;
            }
            if let Some(hex) = resolve_scheme_color(val_str, &variables) {
                globals.insert(clean_k, hex);
                report.imported_count = report.imported_count.saturating_add(1);
            } else {
                report.skipped_commands.push(format!("global:{k}"));
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(rule_items) = obj.get("rules").and_then(Value::as_array) {
        for (idx, item) in rule_items.iter().take(MAX_SUBLIME_ENTRIES).enumerate() {
            let Some(rule_obj) = item.as_object() else {
                report.skipped_commands.push(format!("rule:{idx}"));
                continue;
            };
            let Some(raw_scope) = rule_obj.get("scope").and_then(Value::as_str) else {
                report
                    .skipped_commands
                    .push(format!("rule:{idx}:missing_scope"));
                continue;
            };
            let scope = sanitize_metadata_line(raw_scope, 256);
            if scope.is_empty() {
                report
                    .skipped_commands
                    .push(format!("rule:{idx}:empty_scope"));
                continue;
            }
            let rule_name = rule_obj
                .get("name")
                .and_then(Value::as_str)
                .map(|s| sanitize_metadata_line(s, 128))
                .filter(|s| !s.is_empty());
            let foreground = match rule_obj.get("foreground").and_then(Value::as_str) {
                Some(raw_fg) => match resolve_scheme_color(raw_fg, &variables) {
                    Some(hex) => Some(hex),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:foreground"));
                        None
                    }
                },
                None => None,
            };
            let background = match rule_obj.get("background").and_then(Value::as_str) {
                Some(raw_bg) => match resolve_scheme_color(raw_bg, &variables) {
                    Some(hex) => Some(hex),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:background"));
                        None
                    }
                },
                None => None,
            };
            let font_style = match rule_obj.get("font_style").and_then(Value::as_str) {
                Some(raw_fs) => match sanitize_font_style(raw_fs) {
                    Some(fs) => Some(fs),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:font_style"));
                        None
                    }
                },
                None => None,
            };
            rules.push(SublimeColorRule {
                name: rule_name,
                scope,
                foreground,
                background,
                font_style,
            });
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    let wcag_aa_globals_ok = match (globals.get("foreground"), globals.get("background")) {
        (Some(fg), Some(bg)) => match (parse_rgb_triplet(fg), parse_rgb_triplet(bg)) {
            (Some(fg_rgb), Some(bg_rgb)) => {
                Some(srx_icons::palette::contrast_ratio(fg_rgb, bg_rgb) >= 4.5)
            }
            _ => None,
        },
        _ => None,
    };

    Ok((
        SublimeColorScheme {
            name,
            variables,
            globals,
            rules,
            wcag_aa_globals_ok,
        },
        report,
    ))
}

fn format_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04X}"));
                } else {
                    out.push_str(&format!("\\U{code:08X}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_toml_json_value(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                n.as_f64().filter(|f| f.is_finite()).map(|f| format!("{f}"))
            }
        }
        Value::String(s) => Some(format_toml_basic_string(s)),
        Value::Array(items) => {
            let mut rendered = Vec::with_capacity(items.len());
            for item in items {
                if matches!(item, Value::Array(_) | Value::Object(_) | Value::Null) {
                    return None;
                }
                rendered.push(format_toml_json_value(item)?);
            }
            Some(format!("[{}]", rendered.join(", ")))
        }
        Value::Null | Value::Object(_) => None,
    }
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
        if let Some(rendered) = format_toml_json_value(v) {
            out.push_str(&format!("{} = {rendered}\n", format_toml_basic_string(k)));
        }
    }
    for rule in rules {
        out.push_str(&format!(
            "\n[[keybindings]]\nchord = {}\ncommand = {}\n",
            format_toml_basic_string(&rule.chord),
            format_toml_basic_string(&rule.command_id)
        ));
    }
    out
}

/// Renders imported keybindings, settings, snippets, and color schemes as `<config_dir>/sublime.toml`.
pub fn render_imported_sublime_bundle_toml(
    rules: &[KeybindingRule],
    settings: &BTreeMap<String, Value>,
    snippets: &[SublimeSnippet],
    schemes: &[SublimeColorScheme],
) -> String {
    let mut out = render_imported_sublime_toml(rules, settings);
    for snip in snippets {
        out.push_str(&format!(
            "\n[[snippets]]\ntab_trigger = {}\ncontent = {}\n",
            format_toml_basic_string(&snip.tab_trigger),
            format_toml_basic_string(&snip.content)
        ));
        if let Some(scope) = &snip.scope {
            out.push_str(&format!("scope = {}\n", format_toml_basic_string(scope)));
        }
        if let Some(desc) = &snip.description {
            out.push_str(&format!(
                "description = {}\n",
                format_toml_basic_string(desc)
            ));
        }
    }
    for scheme in schemes {
        out.push_str(&format!(
            "\n[[color_schemes]]\nname = {}\nglobals_count = {}\nrules_count = {}\n",
            format_toml_basic_string(&scheme.name),
            scheme.globals.len(),
            scheme.rules.len()
        ));
        if let Some(ok) = scheme.wcag_aa_globals_ok {
            out.push_str(&format!("wcag_aa_globals_ok = {ok}\n"));
        }
        if !scheme.globals.is_empty() {
            out.push_str("[color_schemes.globals]\n");
            for (k, v) in &scheme.globals {
                out.push_str(&format!(
                    "{} = {}\n",
                    format_toml_basic_string(k),
                    format_toml_basic_string(v)
                ));
            }
        }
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
    fn snippet_xml_importer_handles_cdata_entities_and_rejects_xxe() {
        let valid = r#"<snippet>
            <content><![CDATA[fn ${1:name}() { println!("hi"); }]]></content>
            <tabTrigger>fn_hi</tabTrigger>
            <scope>source.rust</scope>
            <description>Function &amp; greeting</description>
        </snippet>"#;
        let (snip, report) = import_sublime_snippet_xml(valid)
            .unwrap_or_else(|e| panic!("snippet import failed: {e}"));
        assert_eq!(snip.tab_trigger, "fn_hi");
        assert_eq!(snip.scope.as_deref(), Some("source.rust"));
        assert_eq!(snip.description.as_deref(), Some("Function & greeting"));
        assert!(snip.content.contains("${1:name}"));
        assert_eq!(report.imported_count, 1);

        for bad in [
            r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><snippet><content>&xxe;</content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>&unknown;</content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>   </content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>ok</content><tabTrigger></tabTrigger></snippet>"#,
            r#"<?xml-stylesheet type="text/xsl" href="evil.xsl"?><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>"#,
        ] {
            assert!(
                import_sublime_snippet_xml(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn color_scheme_importer_resolves_vars_checks_wcag_and_skips_css_funcs() {
        let raw = r##"{
            // comment
            "name": "Sharbh Test",
            "variables": {
                "bg": "#1e1e2e",
                "fg": "#cdd6f4",
                "accent": "#89b4fa",
                "bad_cycle": "var(bad_cycle)",
                "bad_fn": "color(red alpha(50%))"
            },
            "globals": {
                "background": "var(bg)",
                "foreground": "var(fg)",
                "caret": "var(bad_fn)"
            },
            "rules": [
                {
                    "name": "Keyword",
                    "scope": "keyword.control",
                    "foreground": "var(accent)",
                    "font_style": "bold italic"
                },
                {
                    "name": "BadRule",
                    "scope": "comment",
                    "foreground": "rgb(1, 2, 3)",
                    "font_style": "blink"
                }
            ]
        }"##;
        let (scheme, report) = import_sublime_color_scheme_jsonc(raw)
            .unwrap_or_else(|e| panic!("color scheme import failed: {e}"));
        assert_eq!(scheme.name, "Sharbh Test");
        assert_eq!(
            scheme.globals.get("background").map(String::as_str),
            Some("#1e1e2e")
        );
        assert_eq!(
            scheme.globals.get("foreground").map(String::as_str),
            Some("#cdd6f4")
        );
        assert_eq!(scheme.wcag_aa_globals_ok, Some(true));
        assert_eq!(scheme.rules.len(), 2);
        assert_eq!(scheme.rules[0].foreground.as_deref(), Some("#89b4fa"));
        assert_eq!(scheme.rules[0].font_style.as_deref(), Some("bold italic"));
        assert!(scheme.rules[1].foreground.is_none());
        assert!(scheme.rules[1].font_style.is_none());
        assert!(
            report
                .skipped_commands
                .contains(&"variable:bad_cycle".to_owned())
        );
        assert!(
            report
                .skipped_commands
                .contains(&"variable:bad_fn".to_owned())
        );
        assert!(report.skipped_commands.contains(&"global:caret".to_owned()));
        assert!(
            report
                .skipped_commands
                .contains(&"rule:1:foreground".to_owned())
        );
        assert!(
            report
                .skipped_commands
                .contains(&"rule:1:font_style".to_owned())
        );
    }

    #[test]
    fn sublime_bundle_toml_and_zed_snippet_conversion_parse_cleanly() {
        let (snip, _) = import_sublime_snippet_xml(
            r#"<snippet><content><![CDATA[fn ${1:run}() {}]]></content><tabTrigger>fnr</tabTrigger><scope>source.rust</scope><description>Run fn</description></snippet>"#,
        )
        .unwrap_or_else(|e| panic!("snippet: {e}"));
        let zed = snip.to_zed_snippet_entry();
        assert_eq!(zed.name, "Run fn");
        assert_eq!(zed.prefixes, vec!["fnr"]);
        assert_eq!(zed.body, "fn ${1:run}() {}");
        assert_eq!(zed.description.as_deref(), Some("Run fn"));

        let (scheme, _) = import_sublime_color_scheme_jsonc(
            r##"{ "name": "Dark", "globals": { "background": "#101018", "foreground": "#f0f0f8" }, "rules": [{ "scope": "keyword", "foreground": "#89b4fa" }] }"##,
        )
        .unwrap_or_else(|e| panic!("scheme: {e}"));
        let toml = render_imported_sublime_bundle_toml(&[], &BTreeMap::new(), &[snip], &[scheme]);
        assert!(toml.contains("[[snippets]]"));
        assert!(toml.contains("[[color_schemes]]"));
        assert!(
            toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "rendered bundle TOML must parse cleanly:\n{toml}"
        );
    }

    #[test]
    fn batch_ax_hardens_cdata_toml_escaping_external_paths_and_scheme_keys() {
        // CDATA with >40 `<` chars (generics) and a literal `<tabTrigger>fake</tabTrigger>`.
        let generics = "Vec<Option<Result<T, E>>> ".repeat(12);
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><snippet><content><![CDATA[let x: {generics}; // <tabTrigger>fake</tabTrigger> 'a' \ café]]></content><tabTrigger>real</tabTrigger></snippet>"#
        );
        let (snip, _) = import_sublime_snippet_xml(&xml)
            .unwrap_or_else(|e| panic!("CDATA generics snippet must import: {e}"));
        assert_eq!(snip.tab_trigger, "real");
        let toml = render_imported_sublime_bundle_toml(&[], &BTreeMap::new(), &[snip], &[]);
        assert!(
            toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "TOML with single quotes, backslashes, and Unicode must parse:\n{toml}"
        );

        // Reject BiDi, Unicode tag, and non-xml PIs inside snippet XML.
        for bad in [
            "<snippet><content><![CDATA[ok\u{202E}bad]]></content><tabTrigger>x</tabTrigger></snippet>",
            "<snippet><content><![CDATA[ok\u{E0041}bad]]></content><tabTrigger>x</tabTrigger></snippet>",
            "<?php echo 1; ?><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>",
            "<!ATTLIST snippet id ID #IMPLIED><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>",
        ] {
            assert!(
                import_sublime_snippet_xml(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // External paths with allow_external_roots=true still block sensitive segments and backslashes.
        let proj = r#"{
            "folders": [
                { "path": "/home/u/.env.local" },
                { "path": "../.aws/credentials" },
                { "path": "foo\\.env" },
                { "path": "/opt/safe-lib" }
            ],
            "settings": {
                "tab_size": null,
                "font_size": 999,
                "word_wrap": "auto",
                "rulers": [80, 100]
            }
        }"#;
        let (folders, settings, report) = import_sublime_project_jsonc(proj, "/ws/app", true)
            .unwrap_or_else(|e| panic!("project import: {e}"));
        assert_eq!(folders, vec!["/opt/safe-lib"]);
        assert_eq!(report.rejected_paths.len(), 3);
        assert!(!settings.contains_key("tab_size"));
        assert!(!settings.contains_key("font_size"));
        assert!(settings.contains_key("word_wrap"));
        assert!(settings.contains_key("rulers"));
        let settings_toml = render_imported_sublime_toml(&[], &settings);
        assert!(
            settings_toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "rendered settings TOML must parse:\n{settings_toml}"
        );

        // Empty / BiDi-only color-scheme keys are skipped.
        let scheme_raw = r##"{
            "name": "Keys",
            "variables": { "\u202e": "#ffffff" },
            "globals": { "\u200b": "#000000", "background": "#101018" }
        }"##;
        let (scheme, srep) = import_sublime_color_scheme_jsonc(scheme_raw)
            .unwrap_or_else(|e| panic!("scheme import: {e}"));
        assert!(!scheme.variables.contains_key(""));
        assert!(!scheme.globals.contains_key(""));
        assert_eq!(scheme.globals.len(), 1);
        assert!(
            srep.skipped_commands
                .iter()
                .any(|s| s.starts_with("variable:"))
        );
        assert!(
            srep.skipped_commands
                .iter()
                .any(|s| s.starts_with("global:"))
        );
    }

    #[test]
    fn parse_imported_sublime_bundle_toml_roundtrips_and_revalidates_guards() {
        let rules = vec![KeybindingRule {
            chord: "Primary+D".to_owned(),
            mode: None,
            when: None,
            command_id: "editor.add_next_match".to_owned(),
        }];
        let mut settings = BTreeMap::new();
        settings.insert("word_wrap".to_owned(), Value::String("auto".to_owned()));
        settings.insert("rulers".to_owned(), serde_json::json!([80, 100]));
        let snippets = vec![SublimeSnippet {
            content: "fn ${1:demo}() {$0}".to_owned(),
            tab_trigger: "fnd".to_owned(),
            scope: Some("source.rust".to_owned()),
            description: Some("Demo fn".to_owned()),
        }];
        let (scheme, _) = import_sublime_color_scheme_jsonc(
            r##"{
                "name": "RoundtripDark",
                "globals": { "background": "#101010", "foreground": "#F0F0F0" },
                "rules": []
            }"##,
        )
        .unwrap_or_else(|e| panic!("scheme import: {e}"));
        let rendered = render_imported_sublime_bundle_toml(&rules, &settings, &snippets, &[scheme]);

        let parsed = parse_imported_sublime_bundle_toml(&rendered)
            .unwrap_or_else(|e| panic!("bundle parse: {e}"));
        assert_eq!(parsed.keybindings, rules);
        assert_eq!(parsed.settings.get("word_wrap"), settings.get("word_wrap"));
        assert_eq!(parsed.settings.get("rulers"), settings.get("rulers"));
        assert_eq!(parsed.snippets, snippets);
        assert_eq!(parsed.color_schemes.len(), 1);
        assert_eq!(parsed.color_schemes[0].wcag_aa_globals_ok, Some(true));
        assert_eq!(
            parsed.color_schemes[0].verified_canvas_rgb(),
            Some(([0xF0, 0xF0, 0xF0], [0x10, 0x10, 0x10]))
        );

        let tampered = r##"
[[keybindings]]
chord = "Alt+A"
command = "editor.add_next_match"

[[keybindings]]
chord = "Primary+D"
command = "editor.add_next_match"

[[color_schemes]]
name = "TamperedLowContrast"
wcag_aa_globals_ok = true
[color_schemes.globals]
background = "#222222"
foreground = "#333333"
"##;
        let reparsed = parse_imported_sublime_bundle_toml(tampered)
            .unwrap_or_else(|e| panic!("tampered parse: {e}"));
        assert_eq!(reparsed.keybindings.len(), 1);
        assert_eq!(reparsed.keybindings[0].chord, "Primary+D");
        assert_eq!(reparsed.color_schemes.len(), 1);
        assert_eq!(reparsed.color_schemes[0].wcag_aa_globals_ok, Some(false));
        assert_eq!(reparsed.color_schemes[0].verified_canvas_rgb(), None);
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
