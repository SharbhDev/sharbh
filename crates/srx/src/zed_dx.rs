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
    CMD_COLLAB_FOLLOW, CMD_COLLAB_JOIN, CMD_COLLAB_LEAVE, CMD_COLLAB_PEER_CURSORS,
    CMD_COLLAB_VOICE_STATE, CMD_DELTA_BLAME, CMD_DELTA_COMMENT, CMD_DELTA_RECORD_OP,
    CMD_DELTA_REWIND, CMD_DELTA_SNAPSHOT, CMD_DELTA_WORKTREE_FORK, CMD_DELTA_WORKTREE_SWITCH,
    CollabFollowReq, CollabFollowResp, CollabJoinReq, CollabJoinResp, CollabLeaveReq,
    CollabLeaveResp, CollabPeerCursorsReq, CollabPeerCursorsResp, CollabVoiceStateReq,
    CollabVoiceStateResp, DeltaBlameReq, DeltaBlameResp, DeltaCommentDto, DeltaCommentReq,
    DeltaForkReq, DeltaRecordOpReq, DeltaRecordOpResp, DeltaRewindReq, DeltaSnapshotResp,
    DeltaSwitchReq, DeltaWorktreeDto, EgressTier, ProtoVersion, SocketPlane,
};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_CLI_ZED_FILE_BYTES: u64 = 1024 * 1024;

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
        || thread_id == "."
        || thread_id == ".."
        || thread_id.contains("..")
        || thread_id
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        || !thread_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid thread_id: `{thread_id}`"));
    }
    let validated =
        srx_policy::validate_relay_authority(relay.trim()).map_err(|err| err.to_string())?;
    Ok(format!(
        "srx://thread/{thread_id}?relay={}",
        validated.canonical_url
    ))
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

/// Subcommands under `srx collab` (`CMD_COLLAB_*`, `0x00D0..=0x00D4`).
#[derive(Debug, Subcommand)]
pub enum CollabCommand {
    /// Join a live collaboration room using a validated self-hosted relay.
    Join {
        /// Thread or room identifier (`1..=64` ASCII `[A-Za-z0-9_-]`).
        #[arg(long)]
        thread: String,
        /// Optional self-hosted HTTPS or WSS relay URL.
        #[arg(long)]
        relay: Option<String>,
        /// Egress tier (`airgap-local`, `lan-vpn-mesh`, or `internet-relay`).
        #[arg(long, default_value = "internet-relay")]
        egress: String,
        /// Daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Leave the active collaboration room and start idle reap.
    Leave {
        /// Active room identifier.
        #[arg(long)]
        room: String,
        /// Daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Follow a remote peer by 64-hex node ID, or pass `--unfollow`.
    Follow {
        /// Target peer Ed25519 node ID encoded as 64 hex chars.
        #[arg(long)]
        peer_hex: Option<String>,
        /// Clear the active follow target.
        #[arg(long)]
        unfollow: bool,
        /// Daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Update mute and deafen voice state for the active room.
    Voice {
        /// Active room identifier.
        #[arg(long)]
        room: String,
        /// Mute local microphone.
        #[arg(long)]
        mute: bool,
        /// Deafen audio (implies mute).
        #[arg(long)]
        deafen: bool,
        /// Daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List bounded remote peer cursors for a room.
    Cursors {
        /// Active room identifier.
        #[arg(long)]
        room: String,
        /// Optional relative document path filter.
        #[arg(long)]
        doc: Option<String>,
        /// Daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn parse_collab_egress(raw: &str) -> Result<EgressTier, String> {
    match raw {
        "airgap-local" => Ok(EgressTier::AirgapLocal),
        "lan-vpn-mesh" => Ok(EgressTier::LanVpnMesh),
        "internet-relay" => Ok(EgressTier::InternetRelay),
        other => Err(format!(
            "invalid egress tier '{other}' (expected airgap-local, lan-vpn-mesh, or internet-relay)"
        )),
    }
}

fn parse_peer_node_id_hex(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("peer_hex must be exactly 64 ASCII hex characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_owned())?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_owned())?;
    }
    if out == [0u8; 32] {
        return Err("peer_hex must not be all zeros".to_owned());
    }
    Ok(out)
}

/// Runs `srx collab <subcommand>` over `SocketPlane::Client`.
pub fn run_collab(cmd: CollabCommand) -> i32 {
    match cmd {
        CollabCommand::Join {
            thread,
            relay,
            egress,
            state_dir,
            json,
        } => {
            let tier = match parse_collab_egress(&egress) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            };
            let relay_url = match relay {
                Some(raw) => match srx_policy::validate_relay_authority(raw.trim()) {
                    Ok(validated) => Some(validated.canonical_url),
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        return 2;
                    }
                },
                None => None,
            };
            let sd = resolve_state_dir(state_dir);
            let req = CollabJoinReq {
                thread_id: thread,
                relay_url,
                egress: tier,
                plane: SocketPlane::Client,
                proto_version: ProtoVersion::CURRENT,
            };
            let resp: CollabJoinResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_COLLAB_JOIN, &req) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else {
                println!("Joined room {} (peers: {})", resp.room_id, resp.peer_count);
                0
            }
        }
        CollabCommand::Leave {
            room,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = CollabLeaveReq { room_id: room };
            let resp: CollabLeaveResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_COLLAB_LEAVE, &req) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else {
                println!("Left room (idle_reap_started: {})", resp.idle_reap_started);
                0
            }
        }
        CollabCommand::Follow {
            peer_hex,
            unfollow,
            state_dir,
            json,
        } => {
            let target_node_id = if unfollow {
                None
            } else if let Some(ref hex) = peer_hex {
                match parse_peer_node_id_hex(hex) {
                    Ok(id) => Some(id),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 2;
                    }
                }
            } else {
                eprintln!("ERROR: provide --peer-hex <64-hex> or --unfollow");
                return 2;
            };
            let sd = resolve_state_dir(state_dir);
            let req = CollabFollowReq { target_node_id };
            let resp: CollabFollowResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_COLLAB_FOLLOW, &req) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else {
                match resp.following_node_id {
                    Some(_) => println!("Following peer."),
                    None => println!("Unfollowed peer."),
                }
                0
            }
        }
        CollabCommand::Voice {
            room,
            mute,
            deafen,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = CollabVoiceStateReq {
                room_id: room,
                muted: mute,
                deafened: deafen,
            };
            let resp: CollabVoiceStateResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_COLLAB_VOICE_STATE, &req) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else {
                println!(
                    "Voice updated (muted: {}, deafened: {})",
                    resp.muted, resp.deafened
                );
                0
            }
        }
        CollabCommand::Cursors {
            room,
            doc,
            state_dir,
            json,
        } => {
            let sd = resolve_state_dir(state_dir);
            let req = CollabPeerCursorsReq {
                room_id: room,
                doc_id: doc,
            };
            let resp: CollabPeerCursorsResp =
                match rpc_call(&sd, SocketPlane::Client, CMD_COLLAB_PEER_CURSORS, &req) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                };
            if json {
                print_json_or_err(&resp)
            } else if resp.cursors.is_empty() {
                println!("No remote peer cursors.");
                0
            } else {
                for c in resp.cursors {
                    println!(
                        "{} -> {}:{}:{} (lamport {})",
                        c.device_label, c.doc_id, c.line, c.col, c.updated_lamport
                    );
                }
                0
            }
        }
    }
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
    fn collab_cli_parses_egress_and_rejects_bad_peer_hex() {
        assert_eq!(
            parse_collab_egress("airgap-local").ok(),
            Some(EgressTier::AirgapLocal)
        );
        assert_eq!(
            parse_collab_egress("lan-vpn-mesh").ok(),
            Some(EgressTier::LanVpnMesh)
        );
        assert_eq!(
            parse_collab_egress("internet-relay").ok(),
            Some(EgressTier::InternetRelay)
        );
        assert!(parse_collab_egress("zed-cloud").is_err());

        let valid = "11".repeat(32);
        assert_eq!(parse_peer_node_id_hex(&valid).ok(), Some([0x11u8; 32]));
        assert!(parse_peer_node_id_hex(&"00".repeat(32)).is_err());
        assert!(parse_peer_node_id_hex("abcd").is_err());
        assert!(parse_peer_node_id_hex(&"zz".repeat(32)).is_err());
        assert!(parse_peer_node_id_hex(&format!("{}\u{202E}", "1".repeat(63))).is_err());
    }

    #[test]
    fn validate_share_link_enforces_shared_ssrf_and_cloud_refusal() {
        for (tid, relay) in [
            ("thread-1", "https://delta.dev/r"),
            ("thread-1", "https://api.zed.dev/r"),
            ("thread-1", "https://zed.industries/r"),
            ("thread-1", "http://127.0.0.1/r"),
            ("thread-1", "http://[::1]:8080/r"),
            ("thread-1", "https://169.254.169.254/latest"),
            ("thread-1", "https://10.0.0.1/r"),
            ("thread-1", "https://ok@delta.dev/r"),
            ("../bad", "https://relay.example.org/r"),
            ("thread-1\u{202E}", "https://relay.example.org/r"),
        ] {
            assert!(
                validate_share_link(tid, relay).is_err(),
                "expected refusal for ({tid}, {relay})"
            );
        }
        assert_eq!(
            validate_share_link("thread-1", "https://relay.example.org:8443/r").ok(),
            Some("srx://thread/thread-1?relay=https://relay.example.org:8443/r".to_owned())
        );
    }
}
