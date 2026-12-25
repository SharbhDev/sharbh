use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_META_SLICE_BYTES: usize = 8 * 1024;
pub const MAX_MERMAID_NODES: usize = 40;
pub const MAX_MERMAID_BYTES: usize = 32 * 1024;
pub const MAX_TITLE_BYTES: usize = 256;
pub const MAX_LABELS: usize = 16;
pub const MAX_LABEL_BYTES: usize = 48;
pub const MAX_DEPENDS_ON: usize = 64;
const MAX_PLAN_FILE_BYTES: u64 = 4 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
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
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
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
    target_os = "ios",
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
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_control(c))
}

fn read_regular_bytes_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path is not a regular file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path changed between stat and open: {}",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_regular_bytes_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("Non-UTF-8 file {}: {e}", path.display()))
}

const PLAN_DIR: &str = "plan";
const EPICS_DIR: &str = "plan/epics";
const TASKS_DIR: &str = "plan/tasks";
const README_REL_PATH: &str = "plan/README.md";

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const FORBIDDEN_EXT_KEYS: &[&str] = &[
    "autonomy",
    "sandbox",
    "egress",
    "tier3_override",
    "command",
    "cmd",
    "hook",
    "hooks",
    "url",
    "endpoint",
    "base_url",
    "token",
    "secret",
    "password",
    "env",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanItem {
    pub schema_version: u16,
    pub id: String,
    pub key: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub priority: String,
    pub epic: Option<String>,
    pub depends_on: Vec<String>,
    pub labels: Vec<String>,
    pub ext: BTreeMap<String, ExtValue>,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtValue {
    Str(String),
    Int(i64),
    Bool(bool),
    StrList(Vec<String>),
}

impl ExtValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn to_toml(&self) -> String {
        match self {
            Self::Str(s) => format!("\"{}\"", escape_toml_str(s)),
            Self::Int(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::StrList(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|s| format!("\"{}\"", escape_toml_str(s)))
                    .collect();
                format!("[{}]", parts.join(", "))
            }
        }
    }

    fn to_json(&self) -> String {
        match self {
            Self::Str(s) => format!("\"{}\"", escape_json_str(s)),
            Self::Int(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::StrList(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|s| format!("\"{}\"", escape_json_str(s)))
                    .collect();
                format!("[{}]", parts.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacklogCounts {
    pub total_tasks: usize,
    pub epics: usize,
    pub backlog: usize,
    pub todo: usize,
    pub in_progress: usize,
    pub in_review: usize,
    pub blocked: usize,
    pub done: usize,
    pub cancelled: usize,
}

fn print_usage() {
    println!("Usage: cargo xtask backlog <command> [args...]");
    println!("Commands:");
    println!(
        "  list [--status <s|all>] [--priority <p0..p3>] [--epic <key>] [--milestone <m>] [--ready] [--json]"
    );
    println!("  next [--epic <key>] [--milestone <m>] [--json]");
    println!("  show <key> [--json]");
    println!("  pick [<key>|--next] [--epic <key>] [--milestone <m>]");
    println!("  set-status <key> <status>");
    println!(
        "  add --key <key> --title <title> [--kind task|epic|bug|chore] [--priority p0|p1|p2|p3]"
    );
    println!(
        "      [--status todo|backlog|done] [--epic <key>] [--depends-on <k1,k2>] [--labels <l1,l2>]"
    );
    println!(
        "      [--milestone <m>] [--checkpoint <c>] [--crates <c1,c2>] [--freeze <f1,f2>] [--spec <path>]"
    );
    println!("  sync");
    println!("  check");
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing backlog subcommand.".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "list" => cmd_list(repo_root, rest),
        "next" => cmd_next(repo_root, rest),
        "show" => cmd_show(repo_root, rest),
        "pick" => cmd_pick(repo_root, rest),
        "set-status" => cmd_set_status(repo_root, rest),
        "add" => cmd_add(repo_root, rest),
        "sync" => {
            let changed = sync_repo(repo_root)?;
            if changed {
                println!("OK: updated {README_REL_PATH}");
            } else {
                println!("OK: {README_REL_PATH} already up to date");
            }
            Ok(())
        }
        "check" => {
            check_repo(repo_root)?;
            let items = load_all_items(repo_root)?;
            let counts = compute_counts(&items);
            println!(
                "OK: backlog epics={} tasks={} done={} in_progress={} todo={} backlog={}",
                counts.epics,
                counts.total_tasks,
                counts.done,
                counts.in_progress,
                counts.todo,
                counts.backlog
            );
            Ok(())
        }
        other => Err(format!("Unknown backlog subcommand '{other}'.")),
    }
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value after {flag}."))
}

fn cmd_list(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut status_filter: Option<String> = None;
    let mut priority_filter: Option<String> = None;
    let mut epic_filter: Option<String> = None;
    let mut milestone_filter: Option<String> = None;
    let mut ready_only = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--status" => status_filter = Some(next_val(args, &mut i, "--status")?.to_owned()),
            "--priority" => {
                priority_filter = Some(next_val(args, &mut i, "--priority")?.to_owned())
            }
            "--epic" => epic_filter = Some(next_val(args, &mut i, "--epic")?.to_owned()),
            "--milestone" => {
                milestone_filter = Some(next_val(args, &mut i, "--milestone")?.to_owned())
            }
            "--ready" => ready_only = true,
            "--json" => json = true,
            other => return Err(format!("Unknown backlog list argument '{other}'.")),
        }
        i += 1;
    }

    let items = load_all_items(repo_root)?;
    validate_graph(&items)?;
    let done_keys = done_key_set(&items);

    let mut filtered: Vec<&PlanItem> = items
        .iter()
        .filter(|it| it.kind != "epic")
        .filter(|it| match status_filter.as_deref() {
            None | Some("all") => true,
            Some(st) => it.status == st,
        })
        .filter(|it| match priority_filter.as_deref() {
            None => true,
            Some(p) => it.priority == p,
        })
        .filter(|it| match epic_filter.as_deref() {
            None => true,
            Some(e) => it.epic.as_deref() == Some(e),
        })
        .filter(|it| match milestone_filter.as_deref() {
            None => true,
            Some(m) => item_milestone(it) == Some(m),
        })
        .filter(|it| !ready_only || is_ready(it, &done_keys))
        .collect();

    filtered.sort_by(|a, b| compare_priority_milestone_key(a, b));

    if json {
        let rows: Vec<String> = filtered.iter().map(|it| item_to_json(it)).collect();
        println!("[{}]", rows.join(","));
    } else if filtered.is_empty() {
        println!("No matching backlog items.");
    } else {
        for it in filtered {
            let ready = if is_ready(it, &done_keys) {
                " [ready]"
            } else {
                ""
            };
            println!(
                "{:<24} {:<11} {:<2} {}{}",
                it.key, it.status, it.priority, it.title, ready
            );
        }
    }
    Ok(())
}

fn cmd_next(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut epic_filter: Option<String> = None;
    let mut milestone_filter: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--epic" => epic_filter = Some(next_val(args, &mut i, "--epic")?.to_owned()),
            "--milestone" => {
                milestone_filter = Some(next_val(args, &mut i, "--milestone")?.to_owned())
            }
            "--json" => json = true,
            other => return Err(format!("Unknown backlog next argument '{other}'.")),
        }
        i += 1;
    }

    let items = load_all_items(repo_root)?;
    validate_graph(&items)?;
    let next = find_next_ready(&items, epic_filter.as_deref(), milestone_filter.as_deref())
        .ok_or_else(|| {
            "No ready backlog task found (all todo items are blocked or none exist).".to_owned()
        })?;

    if json {
        println!("{}", item_to_json(next));
    } else {
        println!("{} {} {}", next.key, next.priority, next.title);
        println!("Path: {}", next.rel_path);
        if let Some(epic) = &next.epic {
            println!("Epic: {epic}");
        }
        if let Some(m) = item_milestone(next) {
            println!("Milestone: {m}");
        }
    }
    Ok(())
}

fn cmd_show(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut key: Option<String> = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other if other.starts_with('-') => {
                return Err(format!("Unknown backlog show argument '{other}'."));
            }
            other => {
                if key.is_some() {
                    return Err("Provide exactly one backlog key.".to_owned());
                }
                key = Some(other.to_owned());
            }
        }
    }
    let key = key.ok_or_else(|| "Usage: cargo xtask backlog show <key> [--json]".to_owned())?;
    let items = load_all_items(repo_root)?;
    let item = items
        .iter()
        .find(|it| it.key == key)
        .ok_or_else(|| format!("Backlog item '{key}' not found."))?;
    if json {
        println!("{}", item_to_json(item));
    } else {
        println!("Key: {}", item.key);
        println!("ID: {}", item.id);
        println!("Kind: {}", item.kind);
        println!("Title: {}", item.title);
        println!("Status: {}", item.status);
        println!("Priority: {}", item.priority);
        if let Some(epic) = &item.epic {
            println!("Epic: {epic}");
        }
        if !item.depends_on.is_empty() {
            println!("Depends on: {}", item.depends_on.join(", "));
        }
        if !item.labels.is_empty() {
            println!("Labels: {}", item.labels.join(", "));
        }
        println!("Path: {}", item.rel_path);
        if !item.body.trim().is_empty() {
            println!();
            print!("{}", item.body);
        }
    }
    Ok(())
}

fn cmd_pick(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut explicit_key: Option<String> = None;
    let mut use_next = false;
    let mut epic_filter: Option<String> = None;
    let mut milestone_filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--next" => use_next = true,
            "--epic" => epic_filter = Some(next_val(args, &mut i, "--epic")?.to_owned()),
            "--milestone" => {
                milestone_filter = Some(next_val(args, &mut i, "--milestone")?.to_owned())
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown backlog pick argument '{other}'."));
            }
            other => {
                if explicit_key.is_some() {
                    return Err("Provide at most one backlog key to pick.".to_owned());
                }
                explicit_key = Some(other.to_owned());
            }
        }
        i += 1;
    }

    let items = load_all_items(repo_root)?;
    validate_graph(&items)?;
    let done_keys = done_key_set(&items);

    let target = if let Some(key) = explicit_key {
        if use_next {
            return Err("Do not pass both <key> and --next.".to_owned());
        }
        let item = items
            .iter()
            .find(|it| it.key == key)
            .ok_or_else(|| format!("Backlog item '{key}' not found."))?;
        if item.kind == "epic" {
            return Err(format!(
                "Cannot pick epic '{key}'. Pick a task item instead."
            ));
        }
        if item.status != "todo" {
            return Err(format!(
                "Cannot pick '{key}' with status '{}'. Expected 'todo'.",
                item.status
            ));
        }
        let unmet: Vec<&str> = item
            .depends_on
            .iter()
            .map(String::as_str)
            .filter(|dep| !done_keys.contains(*dep))
            .collect();
        if !unmet.is_empty() {
            return Err(format!(
                "Cannot pick '{key}'. Unfinished dependencies: {}.",
                unmet.join(", ")
            ));
        }
        item
    } else {
        find_next_ready(&items, epic_filter.as_deref(), milestone_filter.as_deref())
            .ok_or_else(|| "No ready backlog task found to pick.".to_owned())?
    };

    update_status_in_file(&target.abs_path, "in_progress")?;
    println!("Picked {}: {}", target.key, target.title);
    println!("Next: cargo xtask flow start feat-{}", target.key);
    Ok(())
}

fn cmd_set_status(repo_root: &Path, args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err("Usage: cargo xtask backlog set-status <key> <status>".to_owned());
    }
    let key = &args[0];
    let new_status = &args[1];
    validate_status(new_status)?;

    let items = load_all_items(repo_root)?;
    let item = items
        .iter()
        .find(|it| it.key == *key)
        .ok_or_else(|| format!("Backlog item '{key}' not found."))?;
    update_status_in_file(&item.abs_path, new_status)?;
    println!("OK: set {} status -> {}", item.key, new_status);
    Ok(())
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn cmd_add(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut key: Option<String> = None;
    let mut title: Option<String> = None;
    let mut kind = "task".to_owned();
    let mut priority = "p1".to_owned();
    let mut status = "todo".to_owned();
    let mut epic: Option<String> = None;
    let mut depends_on: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut ext: BTreeMap<String, ExtValue> = BTreeMap::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => key = Some(next_val(args, &mut i, "--key")?.to_owned()),
            "--title" => title = Some(next_val(args, &mut i, "--title")?.to_owned()),
            "--kind" => kind = next_val(args, &mut i, "--kind")?.to_owned(),
            "--priority" => priority = next_val(args, &mut i, "--priority")?.to_owned(),
            "--status" => status = next_val(args, &mut i, "--status")?.to_owned(),
            "--epic" => epic = Some(next_val(args, &mut i, "--epic")?.to_owned()),
            "--depends-on" => depends_on = split_csv(next_val(args, &mut i, "--depends-on")?),
            "--labels" => labels = split_csv(next_val(args, &mut i, "--labels")?),
            "--milestone" => {
                ext.insert(
                    "milestone".to_owned(),
                    ExtValue::Str(next_val(args, &mut i, "--milestone")?.to_owned()),
                );
            }
            "--checkpoint" => {
                ext.insert(
                    "checkpoint".to_owned(),
                    ExtValue::Str(next_val(args, &mut i, "--checkpoint")?.to_owned()),
                );
            }
            "--crates" => {
                ext.insert(
                    "crates".to_owned(),
                    ExtValue::StrList(split_csv(next_val(args, &mut i, "--crates")?)),
                );
            }
            "--freeze" => {
                ext.insert(
                    "freeze".to_owned(),
                    ExtValue::StrList(split_csv(next_val(args, &mut i, "--freeze")?)),
                );
            }
            "--spec" => {
                ext.insert(
                    "spec".to_owned(),
                    ExtValue::Str(next_val(args, &mut i, "--spec")?.to_owned()),
                );
            }
            other => return Err(format!("Unknown backlog add argument '{other}'.")),
        }
        i += 1;
    }

    let key = key.ok_or_else(|| "Missing required --key.".to_owned())?;
    let title = title.ok_or_else(|| "Missing required --title.".to_owned())?;
    if !is_valid_plan_key(&key) {
        return Err(format!("Invalid plan key '{key}'."));
    }
    validate_kind(&kind)?;
    validate_priority(&priority)?;
    validate_status(&status)?;
    if title.trim().is_empty() || title.len() > MAX_TITLE_BYTES {
        return Err(format!("Title must be 1..={MAX_TITLE_BYTES} bytes."));
    }
    if has_control_or_bidi(&title) {
        return Err("Title contains control or Unicode BiDi characters.".to_owned());
    }
    if let Some(ep) = &epic
        && !is_valid_plan_key(ep)
    {
        return Err(format!("Invalid epic key '{ep}'."));
    }
    for dep in &depends_on {
        if !is_valid_plan_key(dep) {
            return Err(format!("Invalid depends_on key '{dep}'."));
        }
    }
    if labels.len() > MAX_LABELS
        || labels
            .iter()
            .any(|l| l.len() > MAX_LABEL_BYTES || has_control_or_bidi(l))
    {
        return Err("Labels exceed schema limits or contain unsafe characters.".to_owned());
    }
    if depends_on.len() > MAX_DEPENDS_ON {
        return Err("depends_on exceeds 64 entries.".to_owned());
    }
    for (k, v) in &ext {
        validate_ext_key(k)?;
        match v {
            ExtValue::Str(s) if has_control_or_bidi(s) => {
                return Err(format!(
                    "[ext].{k} contains control or Unicode BiDi characters."
                ));
            }
            ExtValue::StrList(items) if items.iter().any(|s| has_control_or_bidi(s)) => {
                return Err(format!(
                    "[ext].{k} contains control or Unicode BiDi characters."
                ));
            }
            _ => {}
        }
    }

    let subdir = if kind == "epic" { EPICS_DIR } else { TASKS_DIR };
    let target_dir = repo_root.join(subdir);
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("Cannot create {}: {e}", target_dir.display()))?;
    let target_path = target_dir.join(format!("{key}.md"));
    if fs::symlink_metadata(&target_path).is_ok() {
        return Err(format!("Backlog file already exists: {subdir}/{key}.md"));
    }

    let id = generate_uuid_v7(&key);
    let mut doc = String::new();
    doc.push_str("<!-- srx:plan:meta -->\n");
    doc.push_str("```toml\n");
    doc.push_str("schema_version = 1\n");
    doc.push_str(&format!("id = \"{id}\"\n"));
    doc.push_str(&format!("key = \"{key}\"\n"));
    doc.push_str(&format!("kind = \"{kind}\"\n"));
    doc.push_str(&format!("title = \"{}\"\n", escape_toml_str(&title)));
    doc.push_str(&format!("status = \"{status}\"\n"));
    doc.push_str(&format!("priority = \"{priority}\"\n"));
    if let Some(ep) = &epic {
        doc.push_str(&format!("epic = \"{}\"\n", escape_toml_str(ep)));
    }
    if !depends_on.is_empty() {
        let parts: Vec<String> = depends_on
            .iter()
            .map(|d| format!("\"{}\"", escape_toml_str(d)))
            .collect();
        doc.push_str(&format!("depends_on = [{}]\n", parts.join(", ")));
    }
    if !labels.is_empty() {
        let parts: Vec<String> = labels
            .iter()
            .map(|l| format!("\"{}\"", escape_toml_str(l)))
            .collect();
        doc.push_str(&format!("labels = [{}]\n", parts.join(", ")));
    }
    if !ext.is_empty() {
        doc.push_str("\n[ext]\n");
        for (ek, ev) in &ext {
            doc.push_str(&format!("{ek} = {}\n", ev.to_toml()));
        }
    }
    doc.push_str("```\n\n");
    doc.push_str(&format!("# {title}\n\n"));
    if kind == "epic" {
        doc.push_str("## Scope\n\n");
        doc.push_str("Define the milestone scope and exit gates for this epic.\n\n");
        doc.push_str("## Verification Gates\n\n");
        doc.push_str("* Pass all workspace tests and license checks for every epic task.\n");
    } else {
        doc.push_str("## Scope\n\n");
        doc.push_str("Implement the pure-Rust change for this backlog item.\n\n");
        doc.push_str("## Acceptance Criteria\n\n");
        doc.push_str("* Satisfy linked specification invariants with fail-closed defaults.\n");
        doc.push_str("* Keep the Cargo license allowlist and crate isolation walls green.\n\n");
        doc.push_str("## Extensive Verification Plan\n\n");
        doc.push_str("* Add unit tests for core logic, boundary inputs, and error paths.\n");
        doc.push_str(
            "* Add integration tests for happy paths, idempotency, and security checks.\n",
        );
        doc.push_str("* Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.\n");
    }

    write_atomic(&target_path, doc.as_bytes())?;
    println!("OK: created {subdir}/{key}.md ({id})");
    Ok(())
}

pub fn load_all_items(repo_root: &Path) -> Result<Vec<PlanItem>, String> {
    let mut items = Vec::new();
    for (dir_rel, expect_epic) in [(EPICS_DIR, true), (TASKS_DIR, false)] {
        let dir = repo_root.join(dir_rel);
        if !dir.is_dir() {
            continue;
        }
        let mut names = Vec::new();
        for entry in
            fs::read_dir(&dir).map_err(|e| format!("Cannot read {}: {e}", dir.display()))?
        {
            let entry = entry.map_err(|e| format!("Read dir entry error: {e}"))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("Read file_type error: {e}"))?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(".md")
            {
                if ft.is_symlink() {
                    return Err(format!("Refusing symlink plan file: {dir_rel}/{name}"));
                }
                if ft.is_file() {
                    names.push(name.to_owned());
                }
            }
        }
        names.sort();
        for name in names {
            let Some(stem) = name.strip_suffix(".md") else {
                continue;
            };
            let rel_path = format!("{dir_rel}/{name}");
            let abs_path = dir.join(&name);
            let raw = read_regular_bytes_capped(&abs_path, MAX_PLAN_FILE_BYTES)
                .map_err(|e| format!("Cannot read {rel_path}: {e}"))?;
            let item = parse_plan_file(stem, &rel_path, &abs_path, &raw)?;
            if expect_epic && item.kind != "epic" {
                return Err(format!(
                    "{rel_path}: files under {EPICS_DIR} must have kind = \"epic\"."
                ));
            }
            if !expect_epic && item.kind == "epic" {
                return Err(format!(
                    "{rel_path}: epic files must live under {EPICS_DIR}, not {TASKS_DIR}."
                ));
            }
            items.push(item);
        }
    }
    Ok(items)
}

pub fn compute_counts(items: &[PlanItem]) -> BacklogCounts {
    let mut counts = BacklogCounts {
        total_tasks: 0,
        epics: 0,
        backlog: 0,
        todo: 0,
        in_progress: 0,
        in_review: 0,
        blocked: 0,
        done: 0,
        cancelled: 0,
    };
    for it in items {
        if it.kind == "epic" {
            counts.epics += 1;
            continue;
        }
        counts.total_tasks += 1;
        match it.status.as_str() {
            "backlog" => counts.backlog += 1,
            "todo" => counts.todo += 1,
            "in_progress" => counts.in_progress += 1,
            "in_review" => counts.in_review += 1,
            "blocked" => counts.blocked += 1,
            "done" => counts.done += 1,
            "cancelled" => counts.cancelled += 1,
            _ => {}
        }
    }
    counts
}

pub fn is_valid_plan_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    !WINDOWS_RESERVED.contains(&key)
}

fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn validate_kind(kind: &str) -> Result<(), String> {
    match kind {
        "epic" | "task" | "bug" | "chore" => Ok(()),
        other => Err(format!("Invalid kind '{other}'.")),
    }
}

fn validate_status(status: &str) -> Result<(), String> {
    match status {
        "backlog" | "todo" | "in_progress" | "in_review" | "blocked" | "done" | "cancelled" => {
            Ok(())
        }
        other => Err(format!("Invalid status '{other}'.")),
    }
}

fn validate_priority(priority: &str) -> Result<(), String> {
    match priority {
        "p0" | "p1" | "p2" | "p3" => Ok(()),
        other => Err(format!("Invalid priority '{other}'.")),
    }
}

fn validate_ext_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(format!("Invalid metadata key '{key}' in [ext]."));
    }
    let lower = key.to_ascii_lowercase();
    if FORBIDDEN_EXT_KEYS.contains(&lower.as_str()) {
        return Err(format!("Forbidden metadata key '{key}' in [ext]."));
    }
    Ok(())
}

fn find_meta_block(raw: &[u8]) -> Result<(usize, usize, usize), String> {
    if raw.is_empty() {
        return Err("Empty plan document.".to_owned());
    }
    let slice = &raw[..raw.len().min(MAX_META_SLICE_BYTES)];
    let mut pos = if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let (line1, after1) =
        next_raw_line(slice, pos).ok_or_else(|| "Missing meta marker line.".to_owned())?;
    if trim_cr(line1) != b"<!-- srx:plan:meta -->" {
        return Err("Line 1 must be <!-- srx:plan:meta -->.".to_owned());
    }
    let (line2, after2) =
        next_raw_line(slice, after1).ok_or_else(|| "Missing opening ```toml fence.".to_owned())?;
    if trim_cr(line2) != b"```toml" {
        return Err("Line 2 must be ```toml.".to_owned());
    }
    pos = after2;
    let toml_start = pos;
    while let Some((line, next_pos)) = next_raw_line(slice, pos) {
        if trim_cr(line) == b"```" {
            return Ok((toml_start, pos, next_pos));
        }
        pos = next_pos;
    }
    Err("Unclosed or oversized (> 8 KiB) metadata block.".to_owned())
}

fn next_raw_line(buf: &[u8], start: usize) -> Option<(&[u8], usize)> {
    if start >= buf.len() {
        return None;
    }
    if let Some(rel) = buf[start..].iter().position(|&b| b == b'\n') {
        Some((&buf[start..start + rel], start + rel + 1))
    } else {
        Some((&buf[start..], buf.len()))
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_plan_file(
    expected_key: &str,
    rel_path: &str,
    abs_path: &Path,
    raw: &[u8],
) -> Result<PlanItem, String> {
    let (toml_start, toml_end, after_fence) =
        find_meta_block(raw).map_err(|e| format!("{rel_path}: {e}"))?;
    let toml_text = std::str::from_utf8(&raw[toml_start..toml_end])
        .map_err(|e| format!("{rel_path}: non-UTF-8 metadata: {e}"))?;
    let body = String::from_utf8_lossy(&raw[after_fence..])
        .trim_start_matches(['\r', '\n'])
        .to_owned();

    let mut top_seen = BTreeSet::new();
    let mut ext_seen = BTreeSet::new();
    let mut in_ext = false;

    let mut schema_version: Option<u16> = None;
    let mut id: Option<String> = None;
    let mut key: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut title: Option<String> = None;
    let mut status: Option<String> = None;
    let mut priority: Option<String> = None;
    let mut epic: Option<String> = None;
    let mut depends_on: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut ext: BTreeMap<String, ExtValue> = BTreeMap::new();

    let lines: Vec<&str> = toml_text.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx].trim();
        idx += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[ext]" {
            in_ext = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            return Err(format!("{rel_path}: unsupported TOML table '{line}'."));
        }
        let (raw_k, raw_v) = line
            .split_once('=')
            .ok_or_else(|| format!("{rel_path}: invalid TOML line '{line}'."))?;
        let k = raw_k.trim();
        let first_val = strip_toml_comment(raw_v.trim());
        // Support multi-line arrays without leaking memory.
        let combined_val: String;
        let v_str = if first_val.starts_with('[') && !first_val.ends_with(']') {
            let mut combined = first_val.to_owned();
            while idx < lines.len() {
                let cont = strip_toml_comment(lines[idx].trim());
                idx += 1;
                combined.push(' ');
                combined.push_str(cont);
                if cont.ends_with(']') {
                    break;
                }
            }
            combined_val = combined;
            combined_val.as_str()
        } else {
            first_val
        };

        if in_ext {
            if !ext_seen.insert(k.to_owned()) {
                return Err(format!("{rel_path}: duplicate [ext] key '{k}'."));
            }
            validate_ext_key(k).map_err(|e| format!("{rel_path}: {e}"))?;
            let val = parse_ext_value(v_str).map_err(|e| format!("{rel_path}: [ext].{k}: {e}"))?;
            ext.insert(k.to_owned(), val);
        } else {
            if !top_seen.insert(k.to_owned()) {
                return Err(format!("{rel_path}: duplicate key '{k}'."));
            }
            match k {
                "schema_version" => {
                    schema_version =
                        Some(v_str.parse::<u16>().map_err(|_| {
                            format!("{rel_path}: invalid schema_version '{v_str}'.")
                        })?);
                }
                "id" => id = Some(parse_toml_string(v_str)?),
                "key" => key = Some(parse_toml_string(v_str)?),
                "kind" => kind = Some(parse_toml_string(v_str)?),
                "title" => title = Some(parse_toml_string(v_str)?),
                "status" => status = Some(parse_toml_string(v_str)?),
                "priority" => priority = Some(parse_toml_string(v_str)?),
                "epic" => epic = Some(parse_toml_string(v_str)?),
                "depends_on" => depends_on = parse_toml_str_array(v_str)?,
                "labels" => labels = parse_toml_str_array(v_str)?,
                other => return Err(format!("{rel_path}: unknown top-level key '{other}'.")),
            }
        }
    }

    let schema_version =
        schema_version.ok_or_else(|| format!("{rel_path}: missing schema_version."))?;
    if schema_version != 1 {
        return Err(format!(
            "{rel_path}: unsupported schema_version {schema_version} (expected 1)."
        ));
    }
    let id = id.ok_or_else(|| format!("{rel_path}: missing id."))?;
    if !is_valid_uuid(&id) {
        return Err(format!("{rel_path}: invalid UUID '{id}'."));
    }
    let key = key.ok_or_else(|| format!("{rel_path}: missing key."))?;
    if !is_valid_plan_key(&key) {
        return Err(format!("{rel_path}: invalid key '{key}'."));
    }
    if key != expected_key {
        return Err(format!(
            "{rel_path}: key '{key}' does not match filename stem '{expected_key}'."
        ));
    }
    let kind = kind.ok_or_else(|| format!("{rel_path}: missing kind."))?;
    validate_kind(&kind).map_err(|e| format!("{rel_path}: {e}"))?;
    let title = title.ok_or_else(|| format!("{rel_path}: missing title."))?;
    if title.trim().is_empty() || title.len() > MAX_TITLE_BYTES || has_control_or_bidi(&title) {
        return Err(format!("{rel_path}: title length or characters invalid."));
    }
    let status = status.ok_or_else(|| format!("{rel_path}: missing status."))?;
    validate_status(&status).map_err(|e| format!("{rel_path}: {e}"))?;
    let priority = priority.ok_or_else(|| format!("{rel_path}: missing priority."))?;
    validate_priority(&priority).map_err(|e| format!("{rel_path}: {e}"))?;
    if let Some(ep) = &epic
        && !is_valid_plan_key(ep)
    {
        return Err(format!("{rel_path}: invalid epic key '{ep}'."));
    }
    if labels.len() > MAX_LABELS
        || labels
            .iter()
            .any(|l| l.trim().is_empty() || l.len() > MAX_LABEL_BYTES || has_control_or_bidi(l))
    {
        return Err(format!(
            "{rel_path}: labels exceed limits or contain unsafe characters."
        ));
    }
    if depends_on.len() > MAX_DEPENDS_ON || depends_on.iter().any(|d| !is_valid_plan_key(d)) {
        return Err(format!(
            "{rel_path}: depends_on exceeds limits or contains invalid key."
        ));
    }
    for (ek, ev) in &ext {
        match ev {
            ExtValue::Str(val) if has_control_or_bidi(val) => {
                return Err(format!(
                    "{rel_path}: [ext].{ek} contains unsafe characters."
                ));
            }
            ExtValue::StrList(vals) if vals.iter().any(|v| has_control_or_bidi(v)) => {
                return Err(format!(
                    "{rel_path}: [ext].{ek} contains unsafe characters."
                ));
            }
            _ => {}
        }
    }

    Ok(PlanItem {
        schema_version,
        id,
        key,
        kind,
        title,
        status,
        priority,
        epic,
        depends_on,
        labels,
        ext,
        rel_path: rel_path.to_owned(),
        abs_path: abs_path.to_path_buf(),
        body,
    })
}

fn strip_toml_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return raw[..idx].trim_end();
        }
    }
    raw
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') || !trimmed.ends_with('"') || trimmed.len() < 2 {
        return Err(format!("expected quoted string, got '{trimmed}'"));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        let Some(hc) = chars.next() else {
                            return Err("truncated \\uXXXX escape".to_owned());
                        };
                        hex.push(hc);
                    }
                    let code = u32::from_str_radix(&hex, 16)
                        .map_err(|_| format!("invalid \\u escape '\\u{hex}'"))?;
                    let decoded = char::from_u32(code)
                        .ok_or_else(|| format!("invalid Unicode scalar '\\u{hex}'"))?;
                    out.push(decoded);
                }
                Some(other) => return Err(format!("unsupported escape '\\{other}'")),
                None => return Err("dangling backslash escape".to_owned()),
            }
        } else if ch == '"' {
            return Err("unescaped quote inside TOML string".to_owned());
        } else if ((ch as u32) < 0x20 && ch != '\t') || ch == '\u{7F}' {
            return Err("unescaped control character inside TOML string".to_owned());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_toml_str_array(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(format!("expected array, got '{trimmed}'"));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            cur.push(ch);
        } else if ch == ',' {
            let item = cur.trim();
            if !item.is_empty() {
                out.push(parse_toml_string(item)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err("unterminated string inside TOML array".to_owned());
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(parse_toml_string(tail)?);
    }
    Ok(out)
}

fn parse_ext_value(raw: &str) -> Result<ExtValue, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        Ok(ExtValue::Str(parse_toml_string(trimmed)?))
    } else if trimmed.starts_with('[') {
        Ok(ExtValue::StrList(parse_toml_str_array(trimmed)?))
    } else if trimmed == "true" {
        Ok(ExtValue::Bool(true))
    } else if trimmed == "false" {
        Ok(ExtValue::Bool(false))
    } else if let Ok(n) = trimmed.parse::<i64>() {
        Ok(ExtValue::Int(n))
    } else {
        Err(format!("unsupported [ext] value '{trimmed}'"))
    }
}

pub fn validate_graph(items: &[PlanItem]) -> Result<(), String> {
    let mut by_key: BTreeMap<&str, &PlanItem> = BTreeMap::new();
    let mut ids = BTreeSet::new();

    for it in items {
        if by_key.insert(it.key.as_str(), it).is_some() {
            return Err(format!("Duplicate plan key '{}'.", it.key));
        }
        if !ids.insert(it.id.as_str()) {
            return Err(format!("Duplicate plan id '{}' on '{}'.", it.id, it.key));
        }
    }

    for it in items {
        if let Some(ep) = &it.epic {
            match by_key.get(ep.as_str()) {
                Some(target) if target.kind == "epic" => {}
                Some(_) => {
                    return Err(format!("{}: epic '{ep}' is not an epic item.", it.rel_path));
                }
                None => {
                    return Err(format!("{}: unresolved epic '{ep}'.", it.rel_path));
                }
            }
        }
        for dep in &it.depends_on {
            if !by_key.contains_key(dep.as_str()) {
                return Err(format!("{}: unresolved dependency '{dep}'.", it.rel_path));
            }
        }
    }

    // 3-color DFS cycle detection across depends_on edges.
    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    let mut cyclic = BTreeSet::new();
    for key in by_key.keys() {
        dfs_cycle(key, &by_key, &mut state, &mut cyclic);
    }
    if !cyclic.is_empty() {
        let list: Vec<&str> = cyclic.into_iter().collect();
        return Err(format!(
            "Dependency cycle detected involving: {}.",
            list.join(", ")
        ));
    }
    Ok(())
}

fn dfs_cycle<'a>(
    key: &'a str,
    by_key: &BTreeMap<&'a str, &'a PlanItem>,
    state: &mut BTreeMap<&'a str, u8>,
    cyclic: &mut BTreeSet<&'a str>,
) {
    match state.get(key).copied().unwrap_or(0) {
        2 => return,
        1 => {
            cyclic.insert(key);
            return;
        }
        _ => {}
    }
    state.insert(key, 1);
    if let Some(item) = by_key.get(key) {
        for dep in &item.depends_on {
            let dep_key = dep.as_str();
            if dep_key == key {
                cyclic.insert(key);
            } else if state.get(dep_key).copied().unwrap_or(0) == 1 {
                cyclic.insert(key);
                cyclic.insert(dep_key);
            } else {
                dfs_cycle(dep_key, by_key, state, cyclic);
            }
        }
    }
    state.insert(key, 2);
}

fn done_key_set(items: &[PlanItem]) -> BTreeSet<&str> {
    items
        .iter()
        .filter(|it| it.status == "done")
        .map(|it| it.key.as_str())
        .collect()
}

fn is_ready(item: &PlanItem, done_keys: &BTreeSet<&str>) -> bool {
    item.kind != "epic"
        && item.status == "todo"
        && item
            .depends_on
            .iter()
            .all(|d| done_keys.contains(d.as_str()))
}

fn priority_rank(p: &str) -> u8 {
    match p {
        "p0" => 0,
        "p1" => 1,
        "p2" => 2,
        "p3" => 3,
        _ => 9,
    }
}

fn status_rank(s: &str) -> u8 {
    match s {
        "in_progress" => 0,
        "in_review" => 1,
        "todo" => 2,
        "blocked" => 3,
        "backlog" => 4,
        "done" => 5,
        "cancelled" => 6,
        _ => 9,
    }
}

fn status_tag(s: &str) -> &'static str {
    match s {
        "backlog" => "[BKLG]",
        "todo" => "[TODO]",
        "in_progress" => "[WIP]",
        "in_review" => "[REV]",
        "blocked" => "[BLK]",
        "done" => "[DONE]",
        "cancelled" => "[CANC]",
        _ => "[UNK]",
    }
}

fn item_milestone(item: &PlanItem) -> Option<&str> {
    item.ext.get("milestone").and_then(ExtValue::as_str)
}

fn compare_priority_milestone_key(a: &PlanItem, b: &PlanItem) -> std::cmp::Ordering {
    priority_rank(&a.priority)
        .cmp(&priority_rank(&b.priority))
        .then_with(|| {
            item_milestone(a)
                .unwrap_or("~")
                .cmp(item_milestone(b).unwrap_or("~"))
        })
        .then_with(|| a.key.cmp(&b.key))
}

fn find_next_ready<'a>(
    items: &'a [PlanItem],
    epic_filter: Option<&str>,
    milestone_filter: Option<&str>,
) -> Option<&'a PlanItem> {
    let done_keys = done_key_set(items);
    let mut candidates: Vec<&PlanItem> = items
        .iter()
        .filter(|it| is_ready(it, &done_keys))
        .filter(|it| match epic_filter {
            None => true,
            Some(ep) => it.epic.as_deref() == Some(ep),
        })
        .filter(|it| match milestone_filter {
            None => true,
            Some(ms) => item_milestone(it) == Some(ms),
        })
        .collect();
    candidates.sort_by(|a, b| compare_priority_milestone_key(a, b));
    candidates.into_iter().next()
}

pub fn update_status_in_file(path: &Path, new_status: &str) -> Result<(), String> {
    validate_status(new_status)?;
    let raw = read_regular_bytes_capped(path, MAX_PLAN_FILE_BYTES)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let (toml_start, toml_end, _) =
        find_meta_block(&raw).map_err(|e| format!("{}: {e}", path.display()))?;

    let mut pos = toml_start;
    let mut replaced: Option<Vec<u8>> = None;
    while let Some((line, next_pos)) = next_raw_line(&raw[..toml_end], pos) {
        let cr = line.ends_with(b"\r");
        let trimmed = trim_cr(line);
        if let Ok(line_str) = std::str::from_utf8(trimmed) {
            let clean = line_str.trim();
            if clean.starts_with('[') && clean.ends_with(']') {
                break;
            }
            if let Some((k, _)) = clean.split_once('=')
                && k.trim() == "status"
            {
                let mut out = Vec::with_capacity(raw.len() + 16);
                out.extend_from_slice(&raw[..pos]);
                out.extend_from_slice(format!("status = \"{new_status}\"").as_bytes());
                if cr {
                    out.push(b'\r');
                }
                if next_pos > pos && raw.get(next_pos - 1) == Some(&b'\n') {
                    out.push(b'\n');
                }
                out.extend_from_slice(&raw[next_pos..]);
                replaced = Some(out);
                break;
            }
        }
        pos = next_pos;
    }

    let updated = replaced.ok_or_else(|| {
        format!(
            "Missing `status = \"...\"` line inside metadata block of {}.",
            path.display()
        )
    })?;
    write_atomic(path, &updated)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file: {}",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", path.display())),
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("Cannot determine parent dir for {}.", path.display()))?;
    if let Ok(pmeta) = fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing symlink or non-directory parent: {}",
            parent.display()
        ));
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("plan");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write {}: {e}", tmp.display()));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Cannot rename {} to {}: {e}", tmp.display(), path.display())
    })
}

fn sanitize_mermaid_label(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '"' | '`'
                | '<'
                | '>'
                | '#'
                | '&'
                | '['
                | ']'
                | '('
                | ')'
                | '{'
                | '}'
                | ';'
                | '\\'
                | '\r'
                | '\n'
        ) || ch.is_control()
            || is_bidi_control(ch)
        {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.trim().chars().take(64).collect()
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace("<!--", "&lt;!--")
        .replace(['\r', '\n'], " ")
}

fn mermaid_node_id(key: &str) -> String {
    format!("n_{}", key.replace('-', "_"))
}

fn render_blocks(items: &[PlanItem]) -> BTreeMap<&'static str, String> {
    let mut blocks = BTreeMap::new();
    let counts = compute_counts(items);
    let next_ready = find_next_ready(items, None, None);

    // 1. summary
    let mut summary = String::new();
    summary.push_str(&format!(
        "* **Epics:** {} | **Tasks:** {} (`{}` done, `{}` in progress, `{}` in review, `{}` blocked, `{}` todo, `{}` backlog, `{}` cancelled)\n",
        counts.epics,
        counts.total_tasks,
        counts.done,
        counts.in_progress,
        counts.in_review,
        counts.blocked,
        counts.todo,
        counts.backlog,
        counts.cancelled
    ));
    match next_ready {
        Some(it) => summary.push_str(&format!(
            "* **Next Ready Feature:** [`{}`](./tasks/{}.md) (`{}`, {})\n",
            it.key,
            it.key,
            it.priority,
            escape_md_cell(&it.title)
        )),
        None => summary.push_str("* **Next Ready Feature:** none\n"),
    }
    blocks.insert("summary", summary);

    // 2. epics
    let mut epics: Vec<&PlanItem> = items.iter().filter(|it| it.kind == "epic").collect();
    epics.sort_by(|a, b| a.key.cmp(&b.key));
    let mut epic_tbl = String::new();
    epic_tbl.push_str("| Epic | Status | Priority | Milestone | Progress | Title |\n");
    epic_tbl.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for ep in epics {
        let ep_tasks: Vec<&PlanItem> = items
            .iter()
            .filter(|it| it.kind != "epic" && it.epic.as_deref() == Some(ep.key.as_str()))
            .collect();
        let done_count = ep_tasks.iter().filter(|it| it.status == "done").count();
        let milestone = item_milestone(ep).unwrap_or("-");
        epic_tbl.push_str(&format!(
            "| [`{}`](./epics/{}.md) | `{}` | `{}` | `{}` | `{}/{}` | {} |\n",
            ep.key,
            ep.key,
            ep.status,
            ep.priority,
            escape_md_cell(milestone),
            done_count,
            ep_tasks.len(),
            escape_md_cell(&ep.title)
        ));
    }
    blocks.insert("epics", epic_tbl);

    // 3. dag
    let mut tasks: Vec<&PlanItem> = items.iter().filter(|it| it.kind != "epic").collect();
    tasks.sort_by(|a, b| a.key.cmp(&b.key));
    let mut dag = String::from("```mermaid\nflowchart TD\n");
    let mut included = BTreeSet::new();
    let mut truncated = false;
    for task in &tasks {
        if included.len() >= MAX_MERMAID_NODES {
            truncated = true;
            break;
        }
        let nid = mermaid_node_id(&task.key);
        let label = sanitize_mermaid_label(&task.title);
        let line = format!("    {nid}[\"{} {label}\"]\n", status_tag(&task.status));
        if dag.len() + line.len() > MAX_MERMAID_BYTES {
            truncated = true;
            break;
        }
        dag.push_str(&line);
        included.insert(task.key.as_str());
    }
    for task in &tasks {
        if !included.contains(task.key.as_str()) {
            continue;
        }
        let to_id = mermaid_node_id(&task.key);
        let mut deps = task.depends_on.clone();
        deps.sort();
        for dep in deps {
            if included.contains(dep.as_str()) {
                let from_id = mermaid_node_id(&dep);
                let line = format!("    {from_id} --> {to_id}\n");
                if dag.len() + line.len() > MAX_MERMAID_BYTES {
                    truncated = true;
                    break;
                }
                dag.push_str(&line);
            }
        }
    }
    dag.push_str("```\n");
    if truncated {
        dag.push_str("\nNote: Mermaid DAG truncated to stay within 40 nodes and 32 KiB.\n");
    }
    blocks.insert("dag", dag);

    // 4. kanban
    let done_keys = done_key_set(items);
    let mut board_tasks: Vec<&PlanItem> = items.iter().filter(|it| it.kind != "epic").collect();
    board_tasks.sort_by(|a, b| {
        priority_rank(&a.priority)
            .cmp(&priority_rank(&b.priority))
            .then_with(|| status_rank(&a.status).cmp(&status_rank(&b.status)))
            .then_with(|| a.key.cmp(&b.key))
    });
    let mut kanban = String::new();
    kanban.push_str("| Key | Status | Priority | Epic | Milestone | Depends On | Title |\n");
    kanban.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for t in board_tasks {
        let ep = t.epic.as_deref().unwrap_or("-");
        let ms = item_milestone(t).unwrap_or("-");
        let deps = if t.depends_on.is_empty() {
            "-".to_owned()
        } else {
            t.depends_on.join(", ")
        };
        let ready = if is_ready(t, &done_keys) {
            " (ready)"
        } else {
            ""
        };
        kanban.push_str(&format!(
            "| [`{}`](./tasks/{}.md) | `{}`{} | `{}` | `{}` | `{}` | {} | {} |\n",
            t.key,
            t.key,
            t.status,
            ready,
            t.priority,
            escape_md_cell(ep),
            escape_md_cell(ms),
            escape_md_cell(&deps),
            escape_md_cell(&t.title)
        ));
    }
    blocks.insert("kanban", kanban);
    blocks
}

fn default_readme_template(version: &str) -> String {
    let mut doc = String::new();
    doc.push_str("# Sharbh Feature Backlog\n\n");
    doc.push_str("* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)\n");
    doc.push_str(&format!("* **Version:** `{version}`\n"));
    doc.push_str("* **Status:** Active Backlog (generated at merge boundary)\n");
    doc.push_str("* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)\n");
    doc.push_str("* **References:** [Plan Spec](../features/plan.md) | [Feature Freeze](../features/freeze.md) | [Release Roadmap](../design/roadmap.md)\n\n");
    doc.push_str(
        "This dashboard summarizes the Git-native Sharbh feature backlog under `plan/`.\n",
    );
    doc.push_str("Run `cargo xtask backlog next` to view the highest-priority ready feature.\n");
    doc.push_str("Run `cargo xtask backlog sync` after editing files under `plan/epics/` or `plan/tasks/`.\n\n");
    doc.push_str("## Summary\n\n");
    doc.push_str("<!-- srx:plan:start:summary -->\n<!-- srx:plan:end:summary -->\n\n");
    doc.push_str("## Epics\n\n");
    doc.push_str("<!-- srx:plan:start:epics -->\n<!-- srx:plan:end:epics -->\n\n");
    doc.push_str("## Dependency Graph\n\n");
    doc.push_str("<!-- srx:plan:start:dag -->\n<!-- srx:plan:end:dag -->\n\n");
    doc.push_str("## Feature Board\n\n");
    doc.push_str("<!-- srx:plan:start:kanban -->\n<!-- srx:plan:end:kanban -->\n");
    doc
}

fn apply_guarded_blocks(
    text: &str,
    blocks: &BTreeMap<&'static str, String>,
) -> Result<String, String> {
    let mut out = text.to_owned();
    for (id, body) in blocks {
        let start_marker = format!("<!-- srx:plan:start:{id} -->");
        let end_marker = format!("<!-- srx:plan:end:{id} -->");
        let start_idx = out
            .find(&start_marker)
            .ok_or_else(|| format!("Missing marker '{start_marker}' in {README_REL_PATH}."))?;
        let after_start = start_idx + start_marker.len();
        let end_rel = out[after_start..]
            .find(&end_marker)
            .ok_or_else(|| format!("Missing marker '{end_marker}' in {README_REL_PATH}."))?;
        let end_idx = after_start + end_rel;
        let replacement = format!("\n{body}");
        out.replace_range(after_start..end_idx, &replacement);
    }
    Ok(out)
}

fn sync_readme_version_header(text: &str, version: &str) -> String {
    let prefix = "* **Version:** `";
    let mut out = Vec::new();
    for (idx, line) in text.split('\n').enumerate() {
        if idx < 20
            && let Some(after) = line.strip_prefix(prefix)
            && let Some(end) = after.find('`')
        {
            let tail = &after[end + 1..];
            out.push(format!("{prefix}{version}`{tail}"));
            continue;
        }
        out.push(line.to_owned());
    }
    out.join("\n")
}

pub fn sync_repo(repo_root: &Path) -> Result<bool, String> {
    let items = load_all_items(repo_root)?;
    validate_graph(&items)?;
    let blocks = render_blocks(&items);

    fs::create_dir_all(repo_root.join(PLAN_DIR))
        .map_err(|e| format!("Cannot create {PLAN_DIR}/: {e}"))?;
    let readme_path = repo_root.join(README_REL_PATH);
    let version = crate::dispatch::read_version(repo_root).unwrap_or_else(|_| "0.0.1".to_owned());
    let (exists, existing) = match fs::symlink_metadata(&readme_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (false, default_readme_template(&version))
        }
        Err(e) => return Err(format!("Cannot stat {README_REL_PATH}: {e}")),
        Ok(_) => (
            true,
            read_regular_utf8_capped(&readme_path, MAX_PLAN_FILE_BYTES)
                .map_err(|e| format!("Cannot read {README_REL_PATH}: {e}"))?,
        ),
    };
    let synced_header = sync_readme_version_header(&existing, &version);
    let updated = apply_guarded_blocks(&synced_header, &blocks)?;
    if exists && updated == existing {
        return Ok(false);
    }
    write_atomic(&readme_path, updated.as_bytes())?;
    Ok(true)
}

pub fn check_repo(repo_root: &Path) -> Result<(), String> {
    let items = load_all_items(repo_root)?;
    validate_graph(&items)?;
    let readme_path = repo_root.join(README_REL_PATH);
    match fs::symlink_metadata(&readme_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "Missing {README_REL_PATH}. Run `cargo xtask backlog sync`."
            ));
        }
        Err(e) => return Err(format!("Cannot stat {README_REL_PATH}: {e}")),
        Ok(_) => {}
    }
    let existing = read_regular_utf8_capped(&readme_path, MAX_PLAN_FILE_BYTES)
        .map_err(|e| format!("Cannot read {README_REL_PATH}: {e}"))?;
    let blocks = render_blocks(&items);
    let staged = if repo_root.join("VERSION").is_file() {
        let version = crate::dispatch::read_version(repo_root)?;
        sync_readme_version_header(&existing, &version)
    } else {
        existing.clone()
    };
    let expected = apply_guarded_blocks(&staged, &blocks)?;
    if existing != expected {
        return Err(format!(
            "{README_REL_PATH} is out of date. Run `cargo xtask backlog sync`."
        ));
    }
    Ok(())
}

fn generate_uuid_v7(key: &str) -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms: u64 = dur.as_millis() as u64;
    let seed = format!("{key}:{}:{}", dur.as_nanos(), std::process::id());
    let digest = sha256_hex(seed.as_bytes());
    let mut b = [0u8; 16];
    // First 6 bytes: 48-bit Unix epoch milliseconds.
    b[0] = ((ms >> 40) & 0xFF) as u8;
    b[1] = ((ms >> 32) & 0xFF) as u8;
    b[2] = ((ms >> 24) & 0xFF) as u8;
    b[3] = ((ms >> 16) & 0xFF) as u8;
    b[4] = ((ms >> 8) & 0xFF) as u8;
    b[5] = (ms & 0xFF) as u8;
    // Remaining 10 bytes from SHA-256 digest.
    for i in 0..10 {
        let off = i * 2;
        let byte = u8::from_str_radix(&digest[off..off + 2], 16).unwrap_or(0);
        b[6 + i] = byte;
    }
    // RFC-9562 version 7 and variant 10xx.
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn item_to_json(it: &PlanItem) -> String {
    let epic = match &it.epic {
        Some(e) => format!("\"{}\"", escape_json_str(e)),
        None => "null".to_owned(),
    };
    let deps: Vec<String> = it
        .depends_on
        .iter()
        .map(|d| format!("\"{}\"", escape_json_str(d)))
        .collect();
    let labels: Vec<String> = it
        .labels
        .iter()
        .map(|l| format!("\"{}\"", escape_json_str(l)))
        .collect();
    let ext_pairs: Vec<String> = it
        .ext
        .iter()
        .map(|(k, v)| format!("\"{}\":{}", escape_json_str(k), v.to_json()))
        .collect();
    format!(
        "{{\"schema_version\":{},\"id\":\"{}\",\"key\":\"{}\",\"kind\":\"{}\",\"title\":\"{}\",\"status\":\"{}\",\"priority\":\"{}\",\"epic\":{epic},\"depends_on\":[{}],\"labels\":[{}],\"path\":\"{}\",\"ext\":{{{}}}}}",
        it.schema_version,
        escape_json_str(&it.id),
        escape_json_str(&it.key),
        escape_json_str(&it.kind),
        escape_json_str(&it.title),
        escape_json_str(&it.status),
        escape_json_str(&it.priority),
        deps.join(","),
        labels.join(","),
        escape_json_str(&it.rel_path),
        ext_pairs.join(",")
    )
}

#[cfg(test)]
mod backlog_hardening_tests {
    use super::*;

    #[test]
    fn parse_plan_file_rejects_bidi_invisible_and_invalid_ext_keys() {
        let base = "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"01950000-0000-7000-8000-000000000001\"\nkey = \"ab-1\"\nkind = \"task\"\ntitle = \"Bad\u{200B}Title\"\nstatus = \"todo\"\npriority = \"p1\"\n```\n";
        assert!(
            parse_plan_file(
                "ab-1",
                "plan/tasks/ab-1.md",
                Path::new("ab-1.md"),
                base.as_bytes()
            )
            .is_err()
        );

        let blank = "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"01950000-0000-7000-8000-000000000001\"\nkey = \"ab-1\"\nkind = \"task\"\ntitle = \"   \"\nstatus = \"todo\"\npriority = \"p1\"\n```\n";
        assert!(
            parse_plan_file(
                "ab-1",
                "plan/tasks/ab-1.md",
                Path::new("ab-1.md"),
                blank.as_bytes()
            )
            .is_err()
        );

        assert!(validate_ext_key("milestone").is_ok());
        assert!(validate_ext_key("bad key").is_err());
        assert!(validate_ext_key("bad\"key").is_err());
        assert!(validate_ext_key("command").is_err());
    }

    #[test]
    fn mermaid_label_sanitizes_graph_breakout_and_bidi() {
        let lbl = sanitize_mermaid_label("Fix] --> evil[\"pwn\"];\u{202E}ok");
        assert!(!lbl.contains(']'));
        assert!(!lbl.contains('['));
        assert!(!lbl.contains(';'));
        assert!(!lbl.contains('"'));
        assert!(!lbl.contains('\u{202E}'));
    }

    #[test]
    fn update_status_does_not_overwrite_ext_table_status() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-backlog-status-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("ab-1.md");
        let raw = "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\n[ext]\nstatus = \"ext-val\"\n```\n";
        let _ = fs::write(&file, raw);
        assert!(update_status_in_file(&file, "done").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
