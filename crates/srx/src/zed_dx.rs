//! Zed and Zed Delta CLI developer-experience subcommands (`srx zed`, `srx delta`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, passive JSONC parsing only, zero proprietary cloud calls.

use crate::client::{rpc_call, rpc_call_empty};
use crate::default_state_dir;
use clap::Subcommand;
use serde::Serialize;
use srx_kit::{
    SettingScope, import_zed_debug_jsonc, import_zed_keymap_jsonc, import_zed_settings_jsonc,
    import_zed_snippets_jsonc, import_zed_theme_jsonc,
};
use srx_proto::{
    CMD_DELTA_BLAME, CMD_DELTA_COMMENT, CMD_DELTA_RECORD_OP, CMD_DELTA_REWIND, CMD_DELTA_SNAPSHOT,
    CMD_DELTA_WORKTREE_FORK, CMD_DELTA_WORKTREE_SWITCH, DeltaBlameReq, DeltaBlameResp,
    DeltaCommentDto, DeltaCommentReq, DeltaForkReq, DeltaRecordOpReq, DeltaRecordOpResp,
    DeltaRewindReq, DeltaSnapshotResp, DeltaSwitchReq, DeltaWorktreeDto, SocketPlane,
};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_CLI_ZED_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CLI_ZED_THEME_FILES: usize = 64;
const MAX_RELAY_URL_BYTES: usize = 2048;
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
    /// Audit a `.zed/` directory for unsafe settings, env vars, or cloud endpoints.
    Audit {
        /// Workspace root or `.zed` directory path.
        dir: PathBuf,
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
    /// Show active virtual worktree, op count, worktree count, and open comments.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show recent causal provenance operations from `srxd`.
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve line-level Agent Blame attribution from `srxd`.
    Blame {
        file: String,
        line: usize,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Fork a lightweight virtual worktree at an existing op ID.
    Fork {
        name: String,
        #[arg(long, default_value_t = 0)]
        from_op_id: u64,
        #[arg(long, default_value = "thread-main")]
        thread_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Switch the active virtual worktree pointer inside `srxd`.
    Switch {
        worktree_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rewind a virtual worktree head pointer while preserving immutable ops.
    Rewind {
        worktree_id: String,
        target_op_id: u64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add or resolve line-anchored review comments inside `srxd`.
    Comment {
        #[command(subcommand)]
        action: DeltaCommentCommand,
    },
    /// Record one immutable causal provenance operation inside `srxd`.
    Record {
        file: String,
        start_line: usize,
        end_line: usize,
        summary: String,
        #[arg(long, default_value = "agent")]
        author_kind: String,
        #[arg(long, default_value = "cli")]
        author: String,
        #[arg(long)]
        acp_source: Option<String>,
        #[arg(long, default_value = "thread-main")]
        thread_id: String,
        #[arg(long, default_value = "vwt-main")]
        worktree_id: String,
        #[arg(long, default_value_t = 0)]
        line_delta: isize,
        #[arg(long, default_value = "")]
        prompt: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List virtual worktrees tracked by `srxd`.
    Worktrees {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List line-anchored review comments tracked by `srxd`.
    Comments {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        thread_id: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx delta comment`.
#[derive(Debug, Subcommand)]
pub enum DeltaCommentCommand {
    /// Add a line-anchored review comment.
    Add {
        file: String,
        line: usize,
        body: String,
        #[arg(long, default_value = "thread-main")]
        thread_id: String,
        #[arg(long, default_value_t = 0)]
        op_id: u64,
        #[arg(long, default_value = "cli")]
        author: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve (or reopen) a line-anchored review comment.
    Resolve {
        id: u64,
        #[arg(long)]
        reopen: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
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

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_err_token(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || is_invisible_or_bidi(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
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
        let mut theme_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        theme_paths.sort();
        for path in theme_paths.into_iter().take(MAX_CLI_ZED_THEME_FILES) {
            if let Some(raw) = read_regular_capped(&path)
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

fn parse_relay_host(authority: &str) -> Result<String, String> {
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid relay URL authority".to_owned());
    }
    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err("invalid bracketed relay host".to_owned());
        };
        let port_opt = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err("invalid relay URL authority".to_owned());
        };
        (format!("[{ipv6}]"), port_opt)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid relay URL port".to_owned());
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| "invalid relay URL port".to_owned())?;
        if port == 0 {
            return Err("invalid relay URL port".to_owned());
        }
    }

    let lower = host.to_ascii_lowercase();
    if lower == "[::1]" {
        return Ok(lower);
    }
    if lower.is_empty()
        || lower.starts_with('.')
        || lower.contains("..")
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err("invalid relay URL host".to_owned());
    }
    let normalized = lower.trim_end_matches('.');
    if normalized.is_empty()
        || normalized
            .split('.')
            .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return Err("invalid relay URL host".to_owned());
    }
    Ok(normalized.to_owned())
}

fn is_forbidden_cloud_host(host: &str) -> bool {
    FORBIDDEN_CLOUD_HOSTS.iter().any(|forbidden| {
        host == *forbidden
            || host
                .strip_suffix(forbidden)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

fn validate_share_link(thread_id: &str, relay: &str) -> Result<String, String> {
    if thread_id.is_empty()
        || thread_id.len() > 128
        || thread_id == "."
        || thread_id == ".."
        || thread_id.contains("..")
        || !thread_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid thread_id: `{}`",
            sanitize_err_token(thread_id)
        ));
    }
    let trimmed = relay.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RELAY_URL_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_or_bidi(c))
        || trimmed.contains(['?', '#', '\\'])
    {
        return Err("invalid relay URL".to_owned());
    }
    let (is_https, rest) = if let Some((scheme, after)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("https") {
            (true, after)
        } else if scheme.eq_ignore_ascii_case("http") {
            (false, after)
        } else {
            return Err("relay URL must use https:// or loopback http://".to_owned());
        }
    } else {
        return Err("relay URL must use https:// or loopback http://".to_owned());
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = parse_relay_host(authority)?;
    if is_forbidden_cloud_host(&host) {
        return Err("proprietary Zed/Delta Cloud endpoints are refused".to_owned());
    }
    if !is_https && !is_loopback_host(&host) {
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
        ZedCommand::Audit { dir, json } => run_delta_audit(&dir, json),
    }
}

fn run_delta_audit(dir: &Path, json: bool) -> i32 {
    let base = resolve_zed_dir(dir);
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
                        "relay": relay.trim(),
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
        DeltaCommand::Audit { dir, json } => run_delta_audit(&dir, json),
        DeltaCommand::Status { state_dir, json } => {
            let sd = resolve_state_dir(state_dir);
            let snap: DeltaSnapshotResp =
                match rpc_call_empty(&sd, SocketPlane::Client, CMD_DELTA_SNAPSHOT) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&snap)
            } else {
                let open_comments = snap.comments.iter().filter(|c| !c.resolved).count();
                println!(
                    "worktree={} ops={} worktrees={} open_comments={}",
                    snap.active_worktree_id,
                    snap.ops.len(),
                    snap.worktrees.len(),
                    open_comments
                );
                0
            }
        }
        DeltaCommand::Log {
            limit,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let snap: DeltaSnapshotResp =
                match rpc_call_empty(&sd, SocketPlane::Client, CMD_DELTA_SNAPSHOT) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            let take_n = limit.min(256);
            let recent: Vec<_> = snap.ops.into_iter().rev().take(take_n).collect();
            if json {
                print_json_or_err(&recent)
            } else if recent.is_empty() {
                println!("No causal Delta operations recorded.");
                0
            } else {
                for op in recent {
                    println!(
                        "#{} {} ({}) {}:{}..{} {}",
                        op.op_id,
                        op.author_label,
                        op.worktree_id,
                        op.file_path,
                        op.line_start,
                        op.line_end,
                        op.summary
                    );
                }
                0
            }
        }
        DeltaCommand::Blame {
            file,
            line,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = DeltaBlameReq {
                file_path: file.clone(),
                line_1based: line,
            };
            let resp: DeltaBlameResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_BLAME, &req) {
                    Ok(r) => r,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else if let Some(op) = resp.op {
                println!(
                    "{file}:{line} -> {} (op #{}, change={}): {}",
                    op.author_label, op.op_id, op.change_id_hex, op.summary
                );
                0
            } else {
                println!("No Delta provenance recorded for {file}:{line}.");
                0
            }
        }
        DeltaCommand::Fork {
            name,
            from_op_id,
            thread_id,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = DeltaForkReq {
                name,
                from_op_id,
                thread_id,
            };
            let wt: DeltaWorktreeDto =
                match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_WORKTREE_FORK, &req) {
                    Ok(w) => w,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&wt)
            } else {
                println!(
                    "Forked virtual worktree {} ({}) at op {}",
                    wt.id, wt.name, wt.base_op_id
                );
                0
            }
        }
        DeltaCommand::Switch {
            worktree_id,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = DeltaSwitchReq { worktree_id };
            let wt: DeltaWorktreeDto =
                match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_WORKTREE_SWITCH, &req) {
                    Ok(w) => w,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&wt)
            } else {
                println!(
                    "Active virtual worktree: {} ({}, head_op={})",
                    wt.id, wt.name, wt.head_op_id
                );
                0
            }
        }
        DeltaCommand::Rewind {
            worktree_id,
            target_op_id,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = DeltaRewindReq {
                worktree_id,
                target_op_id,
            };
            let wt: DeltaWorktreeDto =
                match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_REWIND, &req) {
                    Ok(w) => w,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&wt)
            } else {
                println!(
                    "Rewound virtual worktree {} to op {} (immutable ops preserved).",
                    wt.id, wt.head_op_id
                );
                0
            }
        }
        DeltaCommand::Comment { action } => match action {
            DeltaCommentCommand::Add {
                file,
                line,
                body,
                thread_id,
                op_id,
                author,
                state_dir,
                json,
            } => {
                let sd = resolve_state_dir(state_dir);
                let req = DeltaCommentReq {
                    action: "add".to_owned(),
                    comment_id: None,
                    thread_id,
                    file_path: file,
                    line_1based: line,
                    op_id,
                    author,
                    body,
                    resolved: false,
                };
                let c: DeltaCommentDto =
                    match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_COMMENT, &req) {
                        Ok(c) => c,
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            return 1;
                        }
                    };
                if json {
                    print_json_or_err(&c)
                } else {
                    println!(
                        "Added comment #{} at {}:{}",
                        c.id, c.file_path, c.line_1based
                    );
                    0
                }
            }
            DeltaCommentCommand::Resolve {
                id,
                reopen,
                state_dir,
                json,
            } => {
                let sd = resolve_state_dir(state_dir);
                let req = DeltaCommentReq {
                    action: "resolve".to_owned(),
                    comment_id: Some(id),
                    thread_id: String::new(),
                    file_path: String::new(),
                    line_1based: 0,
                    op_id: 0,
                    author: String::new(),
                    body: String::new(),
                    resolved: !reopen,
                };
                let c: DeltaCommentDto =
                    match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_COMMENT, &req) {
                        Ok(c) => c,
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            return 1;
                        }
                    };
                if json {
                    print_json_or_err(&c)
                } else {
                    println!("Comment #{} resolved={}", c.id, c.resolved);
                    0
                }
            }
        },
        DeltaCommand::Record {
            file,
            start_line,
            end_line,
            summary,
            author_kind,
            author,
            acp_source,
            thread_id,
            worktree_id,
            line_delta,
            prompt,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let timestamp_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
            let req = DeltaRecordOpReq {
                parent_op_ids: Vec::new(),
                thread_id,
                turn_id: 0,
                worktree_id,
                author_kind,
                author_label: author,
                acp_source,
                change_id_hex: "cli-record".to_owned(),
                diff_bytes_b64: String::new(),
                prompt_text: prompt,
                file_path: file,
                line_start: start_line,
                line_end: end_line,
                line_delta,
                summary,
                timestamp_ns,
            };
            let resp: DeltaRecordOpResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_DELTA_RECORD_OP, &req) {
                    Ok(r) => r,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else {
                println!(
                    "Recorded op #{} (patch={}): {}",
                    resp.op_id, resp.patch_hash_hex, resp.summary
                );
                0
            }
        }
        DeltaCommand::Worktrees { state_dir, json } => {
            let sd = resolve_state_dir(state_dir);
            let snap: DeltaSnapshotResp =
                match rpc_call_empty(&sd, SocketPlane::Client, CMD_DELTA_SNAPSHOT) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&snap.worktrees)
            } else {
                for wt in snap.worktrees {
                    let mark = if wt.id == snap.active_worktree_id {
                        "*"
                    } else {
                        " "
                    };
                    println!(
                        "{mark} {} ({}) head={} thread={} files={}",
                        wt.id,
                        wt.name,
                        wt.head_op_id,
                        wt.thread_id,
                        wt.active_files.len()
                    );
                }
                0
            }
        }
        DeltaCommand::Comments {
            all,
            thread_id,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let snap: DeltaSnapshotResp =
                match rpc_call_empty(&sd, SocketPlane::Client, CMD_DELTA_SNAPSHOT) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 1;
                    }
                };
            let items: Vec<_> = snap
                .comments
                .into_iter()
                .filter(|c| all || !c.resolved)
                .filter(|c| thread_id.as_deref().is_none_or(|tid| c.thread_id == tid))
                .collect();
            if json {
                print_json_or_err(&items)
            } else if items.is_empty() {
                println!("No matching review comments.");
                0
            } else {
                for c in items {
                    println!(
                        "#{} [{}] {}:{} ({}): {}",
                        c.id,
                        if c.resolved { "resolved" } else { "open" },
                        c.file_path,
                        c.line_1based,
                        c.author,
                        c.body
                    );
                }
                0
            }
        }
    }
}

fn resolve_state_dir(state_dir: Option<PathBuf>) -> PathBuf {
    state_dir.unwrap_or_else(default_state_dir)
}

fn print_json_or_err<T: Serialize>(value: &T) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: failed to serialize JSON output: {e}");
            1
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

    #[test]
    fn validate_share_link_blocks_loopback_prefix_cloud_and_uri_injection() {
        assert!(validate_share_link("thread-1", "https://relay.example.org/ws").is_ok());
        assert!(validate_share_link("thread-1", "http://127.0.0.1:8787").is_ok());
        assert!(validate_share_link("thread-1", "http://localhost:8787/r").is_ok());
        assert!(validate_share_link("thread-1", "http://[::1]:8787").is_ok());

        // Plaintext HTTP loopback prefix spoofing & userinfo bypasses must be rejected.
        assert!(validate_share_link("thread-1", "http://localhost.evil.com/r").is_err());
        assert!(validate_share_link("thread-1", "http://127.0.0.1.evil.com/r").is_err());
        assert!(validate_share_link("thread-1", "http://localhost@evil.com/r").is_err());
        assert!(validate_share_link("thread-1", "https://user:pass@relay.example.org").is_err());

        // Forbidden cloud hosts (including trailing-dot, percent-encoded, and invisible-char variants).
        assert!(validate_share_link("thread-1", "https://zed.dev").is_err());
        assert!(validate_share_link("thread-1", "https://api.zed.dev.").is_err());
        assert!(validate_share_link("thread-1", "https://delta.dev/relay").is_err());
        assert!(validate_share_link("thread-1", "https://zed%2edev").is_err());
        assert!(validate_share_link("thread-1", "https://zed\u{200B}.dev").is_err());

        // Query/fragment/backslash/empty-host/invalid-port and traversal thread_ids.
        assert!(validate_share_link("thread-1", "https://relay.example.org?a=1").is_err());
        assert!(validate_share_link("thread-1", "https://relay.example.org#frag").is_err());
        assert!(validate_share_link("thread-1", "https://relay.example.org\\x").is_err());
        assert!(validate_share_link("thread-1", "https://").is_err());
        assert!(validate_share_link("thread-1", "http://127.0.0.1:0").is_err());
        assert!(validate_share_link("..", "https://relay.example.org").is_err());
        assert!(validate_share_link(".", "https://relay.example.org").is_err());
        assert!(validate_share_link("a..b", "https://relay.example.org").is_err());

        let err = match validate_share_link("\x1b[31mbad", "https://relay.example.org") {
            Err(e) => e,
            Ok(other) => panic!("expected error, got {other}"),
        };
        assert!(!err.contains('\x1b'));
        assert!(err.contains("\\u{001B}"));
    }
}
