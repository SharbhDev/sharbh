//! Zed and Zed Delta CLI developer-experience subcommands (`srx zed`, `srx delta`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, passive JSONC parsing only, zero proprietary cloud calls.

use clap::Subcommand;
use serde::Serialize;
use srx_kit::{
    SettingScope, import_zed_debug_jsonc, import_zed_keymap_jsonc, import_zed_settings_jsonc,
    import_zed_snippets_jsonc, import_zed_theme_jsonc,
};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_CLI_ZED_FILE_BYTES: u64 = 1024 * 1024;
const FORBIDDEN_CLOUD_HOSTS: &[&str] = &["delta.dev", "zed.dev", "zed.industries"];

/// Subcommands under `srx zed`.
#[derive(Debug, Subcommand)]
pub enum ZedCommand {
    /// Passively import Zed settings, keymap, debug, snippets, tasks, and themes.
    Import {
        /// Workspace root or `.zed` directory path.
        dir: PathBuf,
        /// Config scope (`workspace` or `user`).
        #[arg(long, default_value = "workspace")]
        scope: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx delta`.
#[derive(Debug, Subcommand)]
pub enum DeltaCommand {
    /// Build a self-hosted `srx://thread/...` link (refuses proprietary cloud hosts).
    Share {
        /// Thread identifier (alphanumeric, `-`, `_`, `.`).
        thread_id: String,
        /// Self-hosted relay URL (`https://...` or loopback `http://`).
        #[arg(long)]
        relay: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Audit a `.zed/` directory for unsafe settings, env vars, or cloud endpoints.
    Audit {
        /// Workspace root or `.zed` directory path.
        dir: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct ZedImportReport {
    base_dir: String,
    scope: String,
    files_loaded: Vec<String>,
    base_keymap: String,
    theme_mode: String,
    tab_size: usize,
    relative_line_numbers: bool,
    keymap_bindings: usize,
    debug_configs: usize,
    snippets: usize,
    themes: usize,
    tasks_detected: usize,
    ignored_unsafe_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DeltaAuditReport {
    base_dir: String,
    ok: bool,
    files_scanned: usize,
    unsafe_keys: Vec<String>,
}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn resolve_zed_dir(dir: &Path) -> PathBuf {
    let nested = dir.join(".zed");
    if let Ok(meta) = fs::symlink_metadata(&nested)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
    {
        return nested;
    }
    dir.to_path_buf()
}

fn read_regular_capped(path: &Path) -> Option<String> {
    let bytes =
        srx_sys::read_regular_file_capped(path, MAX_CLI_ZED_FILE_BYTES, "zed config").ok()?;
    String::from_utf8(bytes).ok()
}

fn scan_zed_dir(base: &Path, scope: SettingScope) -> Result<ZedImportReport, String> {
    let mut report = ZedImportReport {
        base_dir: base.display().to_string(),
        scope: match scope {
            SettingScope::UserGlobal => "user".to_owned(),
            SettingScope::Workspace => "workspace".to_owned(),
        },
        files_loaded: Vec::new(),
        base_keymap: "VSCode".to_owned(),
        theme_mode: "System".to_owned(),
        tab_size: 4,
        relative_line_numbers: false,
        keymap_bindings: 0,
        debug_configs: 0,
        snippets: 0,
        themes: 0,
        tasks_detected: 0,
        ignored_unsafe_keys: Vec::new(),
    };

    if let Some(raw) = read_regular_capped(&base.join("settings.json")) {
        let imported = import_zed_settings_jsonc(&raw, scope).map_err(|e| e.to_string())?;
        report.files_loaded.push("settings.json".to_owned());
        report.base_keymap = imported.settings.base_keymap.label().to_owned();
        report.theme_mode = imported.settings.theme.mode.label().to_owned();
        report.tab_size = imported.settings.tab_size;
        report.relative_line_numbers = imported.settings.relative_line_numbers;
        report
            .ignored_unsafe_keys
            .extend(imported.ignored_unsafe_keys);
    }

    if let Some(raw) = read_regular_capped(&base.join("keymap.json")) {
        let bindings = import_zed_keymap_jsonc(&raw).map_err(|e| e.to_string())?;
        report.files_loaded.push("keymap.json".to_owned());
        report.keymap_bindings = bindings.len();
    }

    if let Some(raw) = read_regular_capped(&base.join("debug.json")) {
        let dbg = import_zed_debug_jsonc(&raw).map_err(|e| e.to_string())?;
        report.files_loaded.push("debug.json".to_owned());
        report.debug_configs = dbg.configs.len();
        report.ignored_unsafe_keys.extend(dbg.ignored_unsafe_keys);
    }

    if let Some(raw) = read_regular_capped(&base.join("snippets.json")) {
        let cat = import_zed_snippets_jsonc(&raw).map_err(|e| e.to_string())?;
        report.files_loaded.push("snippets.json".to_owned());
        report.snippets = cat.entries().len();
    }

    if let Some(raw) = read_regular_capped(&base.join("tasks.json")) {
        report.files_loaded.push("tasks.json".to_owned());
        report.tasks_detected = raw.matches("\"command\"").count();
    }

    let themes_dir = base.join("themes");
    if let Ok(meta) = fs::symlink_metadata(&themes_dir)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
        && let Ok(entries) = fs::read_dir(&themes_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(raw) = read_regular_capped(&path)
                && let Ok(fam) = import_zed_theme_jsonc(&raw)
            {
                report.themes = report.themes.saturating_add(fam.themes.len());
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    report.files_loaded.push(format!("themes/{name}"));
                }
            }
        }
    }

    Ok(report)
}

fn validate_share_link(thread_id: &str, relay: &str) -> Result<String, String> {
    if thread_id.is_empty()
        || thread_id.len() > 128
        || !thread_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid thread_id: `{thread_id}`"));
    }
    let trimmed = relay.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || is_bidi(c)) {
        return Err("invalid relay URL".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_CLOUD_HOSTS.iter().any(|h| lower.contains(h)) {
        return Err("proprietary Zed/Delta Cloud endpoints are refused".to_owned());
    }
    let ok = lower.starts_with("https://")
        || lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost");
    if !ok {
        return Err("relay URL must use https:// or loopback http://".to_owned());
    }
    Ok(format!("srx://thread/{thread_id}?relay={trimmed}"))
}

/// Executes `srx zed ...` subcommands.
pub fn run_zed(cmd: ZedCommand) -> i32 {
    match cmd {
        ZedCommand::Import { dir, scope, json } => {
            let parsed_scope = match scope.trim().to_ascii_lowercase().as_str() {
                "user" | "global" => SettingScope::UserGlobal,
                "workspace" => SettingScope::Workspace,
                other => {
                    eprintln!("ERROR: invalid --scope `{other}` (use workspace or user).");
                    return 2;
                }
            };
            let base = resolve_zed_dir(&dir);
            let report = match scan_zed_dir(&base, parsed_scope) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return 1;
                }
            };
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: failed to serialize report: {e}");
                        return 1;
                    }
                }
            } else {
                println!(
                    "Imported {} Zed file(s) from {} (scope={})",
                    report.files_loaded.len(),
                    report.base_dir,
                    report.scope
                );
                println!(
                    "  base_keymap={} theme_mode={} tab_size={} relative_line_numbers={}",
                    report.base_keymap,
                    report.theme_mode,
                    report.tab_size,
                    report.relative_line_numbers
                );
                println!(
                    "  keybindings={} debug_configs={} snippets={} themes={} tasks={}",
                    report.keymap_bindings,
                    report.debug_configs,
                    report.snippets,
                    report.themes,
                    report.tasks_detected
                );
                if !report.ignored_unsafe_keys.is_empty() {
                    println!(
                        "  stripped_unsafe_keys={}",
                        report.ignored_unsafe_keys.join(", ")
                    );
                }
            }
            0
        }
    }
}

/// Executes `srx delta ...` subcommands.
pub fn run_delta(cmd: DeltaCommand) -> i32 {
    match cmd {
        DeltaCommand::Share {
            thread_id,
            relay,
            json,
        } => match validate_share_link(&thread_id, &relay) {
            Ok(link) => {
                if json {
                    let payload = serde_json::json!({
                        "thread_id": thread_id,
                        "relay": relay,
                        "link": link,
                    });
                    println!("{payload}");
                } else {
                    println!("{link}");
                }
                0
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                1
            }
        },
        DeltaCommand::Audit { dir, json } => {
            let base = resolve_zed_dir(&dir);
            let scanned = match scan_zed_dir(&base, SettingScope::Workspace) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    return 1;
                }
            };
            let report = DeltaAuditReport {
                base_dir: scanned.base_dir,
                ok: scanned.ignored_unsafe_keys.is_empty(),
                files_scanned: scanned.files_loaded.len(),
                unsafe_keys: scanned.ignored_unsafe_keys,
            };
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: failed to serialize audit report: {e}");
                        return 1;
                    }
                }
            } else if report.ok {
                println!(
                    "OK: {} file(s) scanned in {} — zero unsafe keys or cloud endpoints.",
                    report.files_scanned, report.base_dir
                );
            } else {
                println!(
                    "WARN: {} unsafe key(s) detected in {}: {}",
                    report.unsafe_keys.len(),
                    report.base_dir,
                    report.unsafe_keys.join(", ")
                );
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_capped_enforces_size_limit_and_rejects_symlinks() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-zed-dx-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let ok = dir.join("settings.json");
        fs::write(&ok, "{}").map_err(|e| e.to_string())?;
        assert_eq!(read_regular_capped(&ok).as_deref(), Some("{}"));

        let big = dir.join("oversized.json");
        fs::write(&big, vec![b' '; (MAX_CLI_ZED_FILE_BYTES as usize) + 1])
            .map_err(|e| e.to_string())?;
        assert!(read_regular_capped(&big).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&ok, &link).map_err(|e| e.to_string())?;
            assert!(read_regular_capped(&link).is_none());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
