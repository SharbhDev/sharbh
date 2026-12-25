//! Native IDE DX CLI (`srx ide status|import-vscode|tasks|settings|keybindings|profiles|trust|i18n`).

use crate::print_or_json;
use clap::Subcommand;
use serde::Serialize;
use srx_kernel::{
    ProfileRegistry, TasksManifest, WorkspaceTrustDecision, WorkspaceTrustStore,
    import_vscode_tasks_jsonc, import_vscode_workspace_jsonc, resolve_task_order,
};
use srx_kit::{
    I18nCatalog, KeybindingEditorModel, KeybindingEditorRow, LocaleTag, SettingSchemaItem,
    SettingValue, SettingsSearchModel, import_vscode_keybindings_jsonc,
    import_vscode_settings_jsonc,
};
use std::fs::{self};
use std::io::Read as _;
use std::path::{Path, PathBuf};

const MAX_IDE_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_CODE_WORKSPACE_FILES: usize = 64;

/// Subcommands exposed under `srx ide`.
#[derive(Debug, Subcommand)]
pub enum IdeCommand {
    /// Report detected IDE configs, task manifests, and fail-closed trust status.
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Passively import `.vscode/*` and `*.code-workspace` (dry-run unless `--apply`).
    ImportVscode {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// List or resolve topological plans for `.srx/tasks.toml` and `.vscode/tasks.json`.
    Tasks {
        #[command(subcommand)]
        action: IdeTasksCommand,
    },
    /// Search IDE settings schema entries.
    Settings {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Search IDE keybindings and detect chord conflicts.
    Keybindings {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        conflicts_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// List built-in IDE profiles.
    Profiles {
        #[arg(long)]
        json: bool,
    },
    /// Inspect fail-closed Workspace Trust posture for a directory.
    Trust {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect `srx-kit` locale tag resolution and fallback behavior.
    I18n {
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx ide tasks`.
#[derive(Debug, Subcommand)]
pub enum IdeTasksCommand {
    /// List tasks discovered in `.srx/tasks.toml` and `.vscode/tasks.json`.
    List {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Compute topological execution order for `--task` under fail-closed trust checks.
    Plan {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        task: String,
        #[arg(long)]
        trusted: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct IdeStatusReport {
    workspace_dir: String,
    srx_tasks_toml: bool,
    vscode_settings: bool,
    vscode_keybindings: bool,
    vscode_tasks: bool,
    code_workspace_files: usize,
    trust_decision: String,
    active_profile: String,
}

#[derive(Debug, Serialize)]
struct VscodeImportReport {
    workspace_dir: String,
    applied: bool,
    output_path: Option<String>,
    settings_imported: Vec<String>,
    settings_skipped: Vec<String>,
    blocked_security_keys: Vec<String>,
    keybindings_imported: usize,
    tasks_imported: usize,
    auto_run_denied: bool,
    workspace_roots_found: usize,
}

#[derive(Debug, Serialize)]
struct TaskListReport {
    source: String,
    tasks: Vec<TaskSummaryRow>,
}

#[derive(Debug, Serialize)]
struct TaskSummaryRow {
    label: String,
    group: String,
    depends_on: Vec<String>,
    auto_run_denied: bool,
}

#[derive(Debug, Serialize)]
struct SettingEntryRow {
    key: String,
    title: String,
    security_sensitive: bool,
    default_value: String,
}

#[derive(Debug, Serialize)]
struct KeybindingEntryRow {
    command_id: String,
    key_chord: String,
    when_clause: Option<String>,
    conflict_count: usize,
}

#[derive(Debug, Serialize)]
struct ProfilesReport {
    active_id: String,
    profiles: Vec<ProfileRow>,
}

#[derive(Debug, Serialize)]
struct ProfileRow {
    id: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct I18nReport {
    active_locale: String,
    requested_locale: Option<String>,
    registered_locales: Vec<String>,
    fallback_chain: Vec<String>,
}

fn emit_json_or_text<T: Serialize>(as_json: bool, value: &T, human: &str) -> Result<(), String> {
    let val = serde_json::to_value(value).map_err(|e| e.to_string())?;
    print_or_json(&val, as_json, human)
}

fn default_workspace_dir(dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let resolved = match dir {
        Some(p) => p,
        None => std::env::current_dir().map_err(|e| format!("failed reading cwd: {e}"))?,
    };
    if resolved.as_os_str().is_empty()
        || resolved
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || resolved
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
    {
        return Err("workspace directory path is empty or contains unsafe characters".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(&resolved)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("workspace path must be a non-symlink directory".to_owned());
    }
    Ok(resolved)
}

fn default_settings_model() -> SettingsSearchModel {
    SettingsSearchModel::new(vec![
        SettingSchemaItem {
            key: "editor.minimap.enabled".to_owned(),
            title: "Minimap Enabled".to_owned(),
            description: "Show compact minimap overview strip in the code pane.".to_owned(),
            default_value: SettingValue::Bool(true),
            security_sensitive: false,
        },
        SettingSchemaItem {
            key: "breadcrumbs.enabled".to_owned(),
            title: "Breadcrumbs Enabled".to_owned(),
            description: "Show file path breadcrumb navigation bar.".to_owned(),
            default_value: SettingValue::Bool(true),
            security_sensitive: false,
        },
        SettingSchemaItem {
            key: "editor.stickyScroll.enabled".to_owned(),
            title: "Sticky Scroll Enabled".to_owned(),
            description: "Pin enclosing scope headers at top of viewport.".to_owned(),
            default_value: SettingValue::Bool(true),
            security_sensitive: false,
        },
        SettingSchemaItem {
            key: "editor.wordWrap".to_owned(),
            title: "Word Wrap".to_owned(),
            description: "Wrap long editor lines to fit viewport width.".to_owned(),
            default_value: SettingValue::Bool(false),
            security_sensitive: false,
        },
        SettingSchemaItem {
            key: "security.workspace.trust.enabled".to_owned(),
            title: "Workspace Trust".to_owned(),
            description: "Fail-closed trust gate (cannot be weakened by workspace settings)."
                .to_owned(),
            default_value: SettingValue::Bool(true),
            security_sensitive: true,
        },
    ])
}

fn default_keybindings_model() -> KeybindingEditorModel {
    KeybindingEditorModel::new(vec![
        KeybindingEditorRow {
            command_id: "workbench.action.showCommands".to_owned(),
            key_chord: "Cmd+K".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
        KeybindingEditorRow {
            command_id: "workbench.action.toggleSidebarVisibility".to_owned(),
            key_chord: "Cmd+B".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
        KeybindingEditorRow {
            command_id: "workbench.action.togglePanel".to_owned(),
            key_chord: "Cmd+J".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
        KeybindingEditorRow {
            command_id: "workbench.action.openSettings".to_owned(),
            key_chord: "Cmd+,".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
        KeybindingEditorRow {
            command_id: "workbench.action.splitEditor".to_owned(),
            key_chord: "Cmd+\\".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
        KeybindingEditorRow {
            command_id: "sharbh.approval.toggleCapsule".to_owned(),
            key_chord: "Alt+A".to_owned(),
            when_clause: None,
            source: "default".to_owned(),
            is_removal: false,
        },
    ])
}

fn is_regular_non_symlink_in_dir(root: &Path, segments: &[&str]) -> bool {
    if segments.is_empty() || !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let mut cursor = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cursor.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cursor) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.file_type().is_file() {
                return false;
            }
        } else if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn read_regular_file_bounded(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed stating {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed inspecting {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    if opened_meta.len() > MAX_IDE_CONFIG_BYTES {
        return Err(format!(
            "file exceeds {MAX_IDE_CONFIG_BYTES} byte limit: {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_IDE_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > MAX_IDE_CONFIG_BYTES {
        return Err(format!(
            "file exceeds {MAX_IDE_CONFIG_BYTES} byte limit: {}",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn read_confined_utf8(root: &Path, segments: &[&str]) -> Result<Option<String>, String> {
    if segments.is_empty() || !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        return Ok(None);
    }
    let mut cursor = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cursor.push(seg);
        let meta = match fs::symlink_metadata(&cursor) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("failed stating {}: {e}", cursor.display())),
        };
        let is_last = idx + 1 == segments.len();
        if is_last {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing symlink or non-regular file: {}",
                    cursor.display()
                ));
            }
        } else if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing symlink or non-directory path: {}",
                cursor.display()
            ));
        }
    }
    read_regular_file_bounded(&cursor).map(Some)
}

fn count_code_workspace_files(root: &Path) -> usize {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    entries
        .flatten()
        .take(MAX_CODE_WORKSPACE_FILES)
        .filter(|ent| {
            let p = ent.path();
            p.extension().and_then(|e| e.to_str()) == Some("code-workspace")
                && fs::symlink_metadata(&p)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        })
        .count()
}

fn write_imported_toml_secure(root: &Path, content: &str) -> Result<PathBuf, String> {
    let root_meta =
        fs::symlink_metadata(root).map_err(|err| format!("failed inspecting workspace: {err}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err("refusing symlink or non-directory workspace root".to_owned());
    }
    let srx_dir = root.join(".srx");
    match fs::symlink_metadata(&srx_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("refusing symlink or non-directory .srx path".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(&srx_dir)
                .map_err(|err| format!("failed creating .srx dir: {err}"))?;
            let post_meta = fs::symlink_metadata(&srx_dir)
                .map_err(|err| format!("failed re-inspecting .srx dir: {err}"))?;
            if post_meta.file_type().is_symlink() || !post_meta.file_type().is_dir() {
                return Err("refusing symlink or non-directory .srx path".to_owned());
            }
        }
        Err(e) => return Err(format!("failed inspecting .srx dir: {e}")),
    }
    let target = srx_dir.join("imported-vscode.toml");
    crate::diag::write_bundle_nofollow(&target, content.as_bytes())?;
    Ok(target)
}

fn load_tasks_manifest(root: &Path) -> Result<(String, TasksManifest), String> {
    if let Some(raw) = read_confined_utf8(root, &[".srx", "tasks.toml"])? {
        let manifest = TasksManifest::from_toml(&raw).map_err(|e| e.to_string())?;
        return Ok((".srx/tasks.toml".to_owned(), manifest));
    }
    if let Some(raw) = read_confined_utf8(root, &[".vscode", "tasks.json"])? {
        let manifest = import_vscode_tasks_jsonc(&raw).map_err(|e| e.to_string())?;
        return Ok((".vscode/tasks.json (auto-run denied)".to_owned(), manifest));
    }
    Ok((
        "none".to_owned(),
        TasksManifest {
            version: 1,
            tasks: Vec::new(),
        },
    ))
}

fn build_import_report(root: &Path, apply: bool) -> Result<VscodeImportReport, String> {
    let mut report = VscodeImportReport {
        workspace_dir: root.display().to_string(),
        applied: false,
        output_path: None,
        settings_imported: Vec::new(),
        settings_skipped: Vec::new(),
        blocked_security_keys: Vec::new(),
        keybindings_imported: 0,
        tasks_imported: 0,
        auto_run_denied: true,
        workspace_roots_found: 0,
    };

    if let Some(raw) = read_confined_utf8(root, &[".vscode", "settings.json"])? {
        let imported = import_vscode_settings_jsonc(&raw).map_err(|e| e.to_string())?;
        report.settings_imported = imported.imported_keys;
        report.settings_skipped = imported.skipped_keys;
        report.blocked_security_keys = imported.blocked_security_keys;
    }

    if let Some(raw) = read_confined_utf8(root, &[".vscode", "keybindings.json"])? {
        let imported = import_vscode_keybindings_jsonc(&raw).map_err(|e| e.to_string())?;
        report.keybindings_imported = imported.len();
    }

    let mut imported_tasks_toml = String::new();
    if let Some(raw) = read_confined_utf8(root, &[".vscode", "tasks.json"])? {
        let manifest = import_vscode_tasks_jsonc(&raw).map_err(|e| e.to_string())?;
        report.tasks_imported = manifest.tasks.len();
        report.auto_run_denied = manifest.tasks.iter().all(|t| t.auto_run_denied);
        imported_tasks_toml = manifest.to_toml().map_err(|e| e.to_string())?;
    }

    if let Ok(entries) = fs::read_dir(root) {
        for ent in entries.flatten().take(MAX_CODE_WORKSPACE_FILES) {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) == Some("code-workspace")
                && let Ok(raw) = read_regular_file_bounded(&p)
                && let Ok(ws) = import_vscode_workspace_jsonc(&raw)
            {
                report.workspace_roots_found += ws.roots.len();
            }
        }
    }

    if apply {
        let mut toml_out = format!(
            "# Passive VS Code import (auto_run_denied = {})\n# settings_imported = {}\n# keybindings_imported = {}\n# blocked_security_keys = {}\n",
            report.auto_run_denied,
            report.settings_imported.len(),
            report.keybindings_imported,
            report.blocked_security_keys.len()
        );
        if !imported_tasks_toml.is_empty() {
            toml_out.push('\n');
            toml_out.push_str(&imported_tasks_toml);
        }
        let target = write_imported_toml_secure(root, &toml_out)?;
        report.applied = true;
        report.output_path = Some(target.display().to_string());
    }

    Ok(report)
}

/// Dispatches `srx ide <subcommand>`.
pub fn run_ide_command(action: IdeCommand, force_json: bool) -> Result<(), String> {
    match action {
        IdeCommand::Status { dir, json } => {
            let root = default_workspace_dir(dir)?;
            let trust = WorkspaceTrustStore::new();
            let id = root.display().to_string();
            let decision = trust.decision_for(&id, None);
            let profiles = ProfileRegistry::default();
            let report = IdeStatusReport {
                workspace_dir: id,
                srx_tasks_toml: is_regular_non_symlink_in_dir(&root, &[".srx", "tasks.toml"]),
                vscode_settings: is_regular_non_symlink_in_dir(
                    &root,
                    &[".vscode", "settings.json"],
                ),
                vscode_keybindings: is_regular_non_symlink_in_dir(
                    &root,
                    &[".vscode", "keybindings.json"],
                ),
                vscode_tasks: is_regular_non_symlink_in_dir(&root, &[".vscode", "tasks.json"]),
                code_workspace_files: count_code_workspace_files(&root),
                trust_decision: format!("{decision:?}"),
                active_profile: profiles.active_id().to_owned(),
            };
            let text = format!(
                "workspace={} trust={} profile={} srx_tasks={} vscode_settings={} vscode_keybindings={} vscode_tasks={} code_workspaces={}",
                report.workspace_dir,
                report.trust_decision,
                report.active_profile,
                report.srx_tasks_toml,
                report.vscode_settings,
                report.vscode_keybindings,
                report.vscode_tasks,
                report.code_workspace_files
            );
            emit_json_or_text(json || force_json, &report, &text)
        }
        IdeCommand::ImportVscode { dir, apply, json } => {
            let root = default_workspace_dir(dir)?;
            let report = build_import_report(&root, apply)?;
            let text = format!(
                "vscode-import applied={} settings={} skipped={} blocked={} keybindings={} tasks={} auto_run_denied={} roots={}",
                report.applied,
                report.settings_imported.len(),
                report.settings_skipped.len(),
                report.blocked_security_keys.len(),
                report.keybindings_imported,
                report.tasks_imported,
                report.auto_run_denied,
                report.workspace_roots_found
            );
            emit_json_or_text(json || force_json, &report, &text)
        }
        IdeCommand::Tasks { action } => match action {
            IdeTasksCommand::List { dir, json } => {
                let root = default_workspace_dir(dir)?;
                let (source, manifest) = load_tasks_manifest(&root)?;
                let report = TaskListReport {
                    source,
                    tasks: manifest
                        .tasks
                        .iter()
                        .map(|t| TaskSummaryRow {
                            label: t.label.clone(),
                            group: format!("{:?}", t.group),
                            depends_on: t.depends_on.clone(),
                            auto_run_denied: t.auto_run_denied,
                        })
                        .collect(),
                };
                let text = format!("source={} tasks={}", report.source, report.tasks.len());
                emit_json_or_text(json || force_json, &report, &text)
            }
            IdeTasksCommand::Plan {
                dir,
                task,
                trusted,
                json,
            } => {
                let root = default_workspace_dir(dir)?;
                let (_source, manifest) = load_tasks_manifest(&root)?;
                let decision = if trusted {
                    WorkspaceTrustDecision::Trusted
                } else {
                    WorkspaceTrustDecision::Restricted
                };
                let plan =
                    resolve_task_order(&manifest, &task, &root.display().to_string(), decision)
                        .map_err(|e| e.to_string())?;
                let labels: Vec<String> = plan.iter().map(|p| p.label.clone()).collect();
                let text = format!("plan({task}): {}", labels.join(" -> "));
                emit_json_or_text(json || force_json, &plan, &text)
            }
        },
        IdeCommand::Settings { query, json } => {
            let model = default_settings_model();
            let q = query.as_deref().unwrap_or("");
            let rows: Vec<SettingEntryRow> = model
                .search(q)
                .into_iter()
                .map(|s| SettingEntryRow {
                    key: s.key.clone(),
                    title: s.title.clone(),
                    security_sensitive: s.security_sensitive,
                    default_value: format!("{:?}", s.default_value),
                })
                .collect();
            let text = rows
                .iter()
                .map(|r| format!("{} ({})", r.key, r.default_value))
                .collect::<Vec<_>>()
                .join("\n");
            emit_json_or_text(json || force_json, &rows, &text)
        }
        IdeCommand::Keybindings {
            query,
            conflicts_only,
            json,
        } => {
            let model = default_keybindings_model();
            let q = query.as_deref().unwrap_or("");
            let rows: Vec<KeybindingEntryRow> = model
                .search(q)
                .into_iter()
                .filter_map(|i| model.rows().get(i))
                .map(|r| KeybindingEntryRow {
                    command_id: r.command_id.clone(),
                    key_chord: r.key_chord.clone(),
                    when_clause: r.when_clause.clone(),
                    conflict_count: model
                        .detect_conflicts(&r.key_chord, r.when_clause.as_deref())
                        .len()
                        .saturating_sub(1),
                })
                .filter(|r| !conflicts_only || r.conflict_count > 0)
                .collect();
            let text = rows
                .iter()
                .map(|r| {
                    format!(
                        "{} -> {} (conflicts={})",
                        r.key_chord, r.command_id, r.conflict_count
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit_json_or_text(json || force_json, &rows, &text)
        }
        IdeCommand::Profiles { json } => {
            let reg = ProfileRegistry::default();
            let report = ProfilesReport {
                active_id: reg.active_id().to_owned(),
                profiles: reg
                    .list()
                    .into_iter()
                    .map(|p| ProfileRow {
                        id: p.id.clone(),
                        name: p.display_name.clone(),
                    })
                    .collect(),
            };
            let text = format!(
                "active={} count={}",
                report.active_id,
                report.profiles.len()
            );
            emit_json_or_text(json || force_json, &report, &text)
        }
        IdeCommand::Trust { dir, json } => {
            let root = default_workspace_dir(dir)?;
            let store = WorkspaceTrustStore::new();
            let decision = store.decision_for(&root.display().to_string(), None);
            let report = serde_json::json!({
                "workspace": root.display().to_string(),
                "decision": format!("{decision:?}"),
                "fail_closed": true,
            });
            let text = format!("{} -> {decision:?} (fail-closed)", root.display());
            emit_json_or_text(json || force_json, &report, &text)
        }
        IdeCommand::I18n { locale, json } => {
            let mut cat = I18nCatalog::new();
            let mut chain = vec!["en".to_owned()];
            if let Some(ref tag_raw) = locale {
                let tag = LocaleTag::parse(tag_raw).map_err(|e| e.to_string())?;
                chain = if tag.language() == tag.as_str() {
                    if tag.as_str() == "en" {
                        vec!["en".to_owned()]
                    } else {
                        vec![tag.as_str().to_owned(), "en".to_owned()]
                    }
                } else {
                    vec![
                        tag.as_str().to_owned(),
                        tag.language().to_owned(),
                        "en".to_owned(),
                    ]
                };
                cat.set_active_locale(tag);
            }
            let report = I18nReport {
                active_locale: cat.active_locale().as_str().to_owned(),
                requested_locale: locale,
                registered_locales: cat
                    .registered_locales()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                fallback_chain: chain,
            };
            let text = format!(
                "active={} fallback={}",
                report.active_locale,
                report.fallback_chain.join(" -> ")
            );
            emit_json_or_text(json || force_json, &report, &text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_vscode_blocks_security_keys_and_denies_autorun() {
        let dir = std::env::temp_dir().join(format!("srx-ide-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".vscode")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::write(
            dir.join(".vscode/settings.json"),
            "// comment\n{ \"editor.minimap.enabled\": false, \"telemetry.enableTelemetry\": true }\n",
        )
        .unwrap_or_else(|e| panic!("write settings: {e}"));
        fs::write(
            dir.join(".vscode/keybindings.json"),
            "[{ \"key\": \"ctrl+p\", \"command\": \"workbench.action.quickOpen\" }]\n",
        )
        .unwrap_or_else(|e| panic!("write keybindings: {e}"));
        fs::write(
            dir.join(".vscode/tasks.json"),
            "{ \"version\": \"2.0.0\", \"tasks\": [{ \"label\": \"build\", \"type\": \"shell\", \"command\": \"cargo\", \"args\": [\"build\"] }] }\n",
        )
        .unwrap_or_else(|e| panic!("write tasks: {e}"));

        let dry = build_import_report(&dir, false).unwrap_or_else(|e| panic!("dry: {e}"));
        assert!(!dry.applied);
        assert_eq!(dry.settings_imported, vec!["editor.minimap.enabled"]);
        assert_eq!(dry.blocked_security_keys, vec!["telemetry.enableTelemetry"]);
        assert_eq!(dry.keybindings_imported, 1);
        assert_eq!(dry.tasks_imported, 1);
        assert!(dry.auto_run_denied);
        assert!(!dir.join(".srx/imported-vscode.toml").exists());

        let applied = build_import_report(&dir, true).unwrap_or_else(|e| panic!("apply: {e}"));
        assert!(applied.applied);
        assert!(dir.join(".srx/imported-vscode.toml").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_keybindings_and_trust_fail_closed() {
        let model = default_settings_model();
        assert!(!model.search("minimap").is_empty());
        let kb = default_keybindings_model();
        assert_eq!(kb.detect_conflicts("Cmd+K", None).len(), 1);
        let store = WorkspaceTrustStore::new();
        assert_eq!(
            store.decision_for("/tmp/untrusted", None),
            WorkspaceTrustDecision::Restricted
        );
    }

    #[test]
    fn import_vscode_rejects_oversize_and_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srx-ide-harden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".vscode"))?;
        fs::write(
            ws.join(".vscode/settings.json"),
            vec![b' '; (MAX_IDE_CONFIG_BYTES as usize) + 1],
        )?;
        assert!(build_import_report(&ws, false).is_err());

        #[cfg(unix)]
        {
            let outside = base.join("outside");
            fs::create_dir_all(&outside)?;
            fs::write(outside.join("settings.json"), "{}")?;
            let _ = fs::remove_file(ws.join(".vscode/settings.json"));
            std::os::unix::fs::symlink(
                outside.join("settings.json"),
                ws.join(".vscode/settings.json"),
            )?;
            assert!(build_import_report(&ws, false).is_err());

            let ws_sym = base.join("ws_sym");
            fs::create_dir_all(&ws_sym)?;
            std::os::unix::fs::symlink(&outside, ws_sym.join(".vscode"))?;
            assert!(build_import_report(&ws_sym, false).is_err());

            fs::create_dir_all(ws_sym.join(".srx"))?;
            std::os::unix::fs::symlink(
                outside.join("settings.json"),
                ws_sym.join(".srx/imported-vscode.toml"),
            )?;
            assert!(write_imported_toml_secure(&ws_sym, "x = 1\n").is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn default_workspace_dir_rejects_parent_traversal_and_regular_files() {
        assert!(default_workspace_dir(Some(PathBuf::from("/tmp/a/../b"))).is_err());
        let file =
            std::env::temp_dir().join(format!("srx-ide-cli-file-test-{}", std::process::id()));
        let _ = fs::write(&file, b"not a dir");
        assert!(default_workspace_dir(Some(file.clone())).is_err());
        let _ = fs::remove_file(&file);
    }
}
