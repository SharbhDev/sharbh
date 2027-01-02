//! CLI subcommands for `srx journal` and `srx notes` (`design/outliner.md` Wave 1C).
//!
//! Dispatches all graph and file-patch operations over `SocketPlane::Client` to `srxd`.

use crate::client::rpc_call_structured;
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use srx_editor::outliner::normalize_page_slug;
use srx_proto::{
    CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY, CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS,
    CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF,
    CMD_GRAPH_STATUS, CMD_OUTLINER_DELETE_PAGE, CMD_OUTLINER_PATCH_FILE, CMD_OUTLINER_RENAME_PAGE,
    CMD_PDF_ANNOTATION_LIST, CMD_PDF_ANNOTATION_UPSERT, CMD_SRS_DUE_LIST, CMD_SRS_RECORD_REVIEW,
    CMD_WHITEBOARD_LOAD, CMD_WHITEBOARD_PATCH, DatalogResultPreset, GraphBacklinksReq,
    GraphBacklinksResp, GraphDatalogQueryReq, GraphDatalogQueryResp, GraphForceLayoutReq,
    GraphForceLayoutResp, GraphNeighborsReq, GraphNeighborsResp, GraphPageListReq,
    GraphPageListResp, GraphQueryReq, GraphQueryResp, GraphReindexPathReq, GraphReindexPathResp,
    GraphResolveRefReq, GraphResolveRefResp, GraphStatusReq, GraphStatusResp,
    OutlinerDeletePageReq, OutlinerDeletePageResp, OutlinerPatchFileReq, OutlinerPatchFileResp,
    OutlinerPatchOp, OutlinerRenamePageReq, OutlinerRenamePageResp, PdfAnnotationListReq,
    PdfAnnotationListResp, PdfAnnotationUpsertReq, PdfAnnotationUpsertResp, SocketPlane,
    SrsDueListReq, SrsDueListResp, SrsRating, SrsRecordReviewReq, SrsRecordReviewResp,
    WhiteboardLoadReq, WhiteboardLoadResp, WhiteboardPatchReq, WhiteboardPatchResp,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_OUTLINER_FILE_BYTES: usize = 600 * 1024;

/// Byte cap for whole-journal reads in `srx journal`.
///
/// The daily journal is a plain dated file. The daemon writes it with a 2 MiB
/// patch limit, so the command-line read must accept the same size. This cap
/// matches `srxd` and does not use the smaller flat-parser cap, because the
/// journal commands read raw bytes and do not parse blocks.
const MAX_JOURNAL_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Subcommands for `srx journal`.
#[derive(Debug, Subcommand)]
pub enum JournalAction {
    /// List recent daily journal entries sorted descending with secret-redacted previews.
    List {
        #[arg(long, default_value_t = 14)]
        limit: usize,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show the daily journal path and vault graph status.
    Open {
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Date override formatted as `YYYY-MM-DD` or `YYYY_MM_DD`.
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Append one bullet entry to the daily journal via hash-guarded patch write.
    Append {
        text: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Date override formatted as `YYYY-MM-DD` or `YYYY_MM_DD`.
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes`.
#[derive(Debug, Subcommand)]
pub enum NotesAction {
    /// Show vault graph status and active lazy worker state.
    Status {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List indexed pages and journals in the vault.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve a `[[page]]` or `((block-uuid))` reference.
    Read {
        target: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List linked backlinks and optional unlinked FTS5 mentions for a page slug.
    Backlinks {
        slug: String,
        #[arg(long)]
        unlinked: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a bounded flat `{{query ...}}` expression on the vault graph.
    Query {
        expr: String,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        /// Render query results as a Markdown table instead of a summary line.
        #[arg(long)]
        table: bool,
        /// Sort table rows by column (`page|task|priority|due|block|path|ord`).
        #[arg(long)]
        sort: Option<String>,
        /// Sort table rows in descending order.
        #[arg(long)]
        desc: bool,
        /// Comma-separated columns (`page,task,priority,due,block,path,ord`).
        #[arg(long)]
        cols: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a stratified `#+BEGIN_QUERY` Datalog query on the vault graph (`0x0818`).
    Datalog {
        expr: String,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Force reindexing of one vault-relative Markdown or Org file (`0x0811`).
    Reindex {
        path: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle/cycle task marker (`TODO -> DOING -> DONE`) on a bullet index via CAS patch write.
    ToggleTask {
        path: String,
        block_idx: usize,
        #[arg(long)]
        later_now: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Atomically rename a vault page and rewrite matching wikilinks (`0x0820`).
    Rename {
        path: String,
        new_title: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Safely delete a vault page with CAS check and backlink count (`0x0821`).
    Delete {
        path: String,
        #[arg(long)]
        confirm: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set, update, or clear `SCHEDULED:` / `DEADLINE:` planning dates on a block (`0x0817`).
    Plan {
        path: String,
        block_idx: usize,
        #[arg(long, default_value = "scheduled")]
        kind: String,
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        repeater: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Upsert or delete a block property (`key:: value` or Org `:key: value`, `0x0817`).
    Property {
        path: String,
        block_idx: usize,
        key: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Upsert or delete a page-level property (`key:: value` or Org `#+KEY: value`, `0x0817`).
    PageProp {
        path: String,
        key: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Insert a new child or sibling block in a vault page via CAS patch (`0x0816`).
    InsertBlock {
        path: String,
        #[arg(long)]
        block: usize,
        #[arg(long)]
        child: bool,
        text: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export a vault page or zoomed subtree as clean Markdown or plain text (blocks secrets).
    Export {
        path: String,
        #[arg(long, default_value = "md")]
        format: String,
        #[arg(long)]
        zoom: Option<usize>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve `((uuid))`, `{{embed ((uuid))}}`, and `{{embed [[Page]]}}` transclusions in a vault note.
    Transclude {
        /// Vault-relative note path (e.g. `pages/architecture.md`).
        #[arg(long)]
        path: String,
        /// Maximum transclusion recursion depth (clamped to 1..=4).
        #[arg(long, default_value_t = 4)]
        max_depth: u8,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List vault page aliases, resolve an alias to its canonical page, or find unlinked alias mentions.
    Aliases {
        /// Resolve one alias or page slug to its canonical vault-relative path.
        #[arg(long)]
        resolve: Option<String>,
        /// Find unlinked mentions of all aliases declared on this page slug or alias.
        #[arg(long)]
        unlinked: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show namespace breadcrumbs and descendant hierarchy tree for the vault or one prefix.
    Hierarchy {
        /// Optional namespace prefix (e.g. `arch` or `arch/net`).
        prefix: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Load, mutate, or passively import YAML whiteboards (`0x081C..=0x081D`).
    Whiteboard {
        #[command(subcommand)]
        action: WhiteboardCliAction,
    },
    /// List or add PDF annotation sidecar entries (`0x081E..=0x081F`).
    Pdf {
        #[command(subcommand)]
        action: PdfCliAction,
    },
    /// Show 1-2 hop graph neighbors for a page slug.
    Neighbors {
        slug: String,
        #[arg(long, default_value_t = 1)]
        depth: u8,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Spaced-repetition `#card` queue and review commands (`0x0819..=0x081A`).
    Srs {
        #[command(subcommand)]
        action: SrsCliAction,
    },
    /// Compute deterministic force-directed Graph View coordinates (`0x081B`).
    Graph {
        #[arg(long, default_value_t = 200)]
        max_nodes: u32,
        #[arg(long, default_value_t = 600)]
        max_edges: u32,
        #[arg(long, default_value_t = 80)]
        iterations: u16,
        #[arg(long)]
        svg: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List and apply reusable Logseq `template:: <name>` block templates.
    Template {
        #[command(subcommand)]
        action: TemplateAction,
    },
    /// Show the configured `default_home` page (or today's journal fallback).
    Home {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List or toggle favorited pages in `.srx/logseq.toml`.
    Favorites {
        #[command(subcommand)]
        action: FavoritesCliAction,
    },
    /// Read or update `[outliner]` settings in `.srx/logseq.toml`.
    Settings {
        #[command(subcommand)]
        action: NotesSettingsCliAction,
    },
    /// List, add, update, or clear declarative `[outliner.macros]` entries.
    Macros {
        #[command(subcommand)]
        action: NotesMacrosCliAction,
    },
    /// List safe vault-local raster assets inside `<vault_root>/assets/`.
    Assets {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes favorites`.
#[derive(Debug, Subcommand)]
pub enum FavoritesCliAction {
    /// List configured favorite pages from `.srx/logseq.toml`.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle a page slug in `.srx/logseq.toml` `[outliner].favorites`.
    Toggle {
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes settings`.
#[derive(Debug, Subcommand)]
pub enum NotesSettingsCliAction {
    /// Read `[outliner]` settings from `.srx/logseq.toml`.
    Get {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update `[outliner]` settings in `.srx/logseq.toml` atomically.
    Set {
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        workflow: Option<String>,
        #[arg(long)]
        home: Option<String>,
        #[arg(long)]
        clear_home: bool,
        #[arg(long)]
        pages_dir: Option<String>,
        #[arg(long)]
        journals_dir: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes macros`.
#[derive(Debug, Subcommand)]
pub enum NotesMacrosCliAction {
    /// List declarative macros from `.srx/logseq.toml`.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set or clear a declarative macro in `.srx/logseq.toml`.
    Set {
        name: String,
        template: Option<String>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes template`.
#[derive(Debug, Subcommand)]
pub enum TemplateAction {
    /// List discovered `template:: <name>` definitions in the vault.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Expand and insert a named template into a vault note via CAS patch write.
    Apply {
        name: String,
        #[arg(long)]
        path: String,
        #[arg(long, default_value_t = 0)]
        block: usize,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes whiteboard`.
#[derive(Debug, Subcommand)]
pub enum WhiteboardCliAction {
    /// Load a YAML whiteboard by slug (`0x081C`).
    Load {
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add one shape (`rect|text|page_embed|block_embed`) to a whiteboard (`0x081D`).
    Add {
        slug: String,
        #[arg(long, default_value = "text")]
        kind: String,
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "")]
        target: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Passively import a Logseq `.edn` whiteboard file into `whiteboards/<slug>.srx-board.yaml`.
    ImportEdn {
        file: PathBuf,
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes pdf`.
#[derive(Debug, Subcommand)]
pub enum PdfCliAction {
    /// List annotations from `assets/<stem>.pdf.annot.yaml` (`0x081E`).
    List {
        stem: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add a highlight or sticky note to `assets/<stem>.pdf.annot.yaml` (`0x081F`).
    Add {
        stem: String,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value = "highlight")]
        kind: String,
        #[arg(long)]
        note: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes srs`.
#[derive(Debug, Subcommand)]
pub enum SrsCliAction {
    /// List due `#card` items for the vault.
    Due {
        #[arg(long, default_value_t = 25)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record an `SM-2` review rating (`again|hard|good|easy`) for a card block ID.
    Review {
        block_id: i64,
        rating: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_vault_root(vault: Option<PathBuf>) -> Result<PathBuf, String> {
    match vault {
        Some(p) => Ok(p),
        None => std::env::current_dir().map_err(|e| format!("cannot resolve current dir: {e}")),
    }
}

/// Converts a Unix timestamp in seconds into civil `(year, month, day)` in UTC (Howard Hinnant algorithm).
fn unix_secs_to_utc_ymd(secs: u64) -> (i64, u32, u32) {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn read_regular_capped(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    srx_sys::read_regular_file_capped(path, max_bytes as u64, label).map_err(|e| e.to_string())
}

struct CliVaultSettings {
    pages_dir: String,
    journals_dir: String,
    is_org: bool,
    preferred_workflow_later: bool,
    default_home: Option<String>,
    favorites: Vec<String>,
}

fn is_valid_cli_vault_dir_segment(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        && !matches!(
            raw.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

fn sanitize_cli_page_name(raw: &str) -> Option<String> {
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('"')
        || trimmed.contains('#')
        || trimmed.contains("[[")
        || trimmed.contains("]]")
        || trimmed.contains("][")
        || trimmed.contains('`')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_cli_toml_array(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    // Read the list as TOML, so that a comma in a quoted name stays in the name.
    // TOML refuses names without quotes. Split such a list at each comma.
    let items = raw
        .parse::<toml::Value>()
        .and_then(toml::Value::try_into::<Vec<String>>)
        .unwrap_or_else(|_| inner.split(',').map(str::to_owned).collect());
    let mut out = Vec::new();
    for item in &items {
        if let Some(clean) = sanitize_cli_page_name(item)
            && !out.iter().any(|existing: &String| existing == &clean)
        {
            out.push(clean);
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

fn read_cli_vault_settings(vault_root: &Path) -> CliVaultSettings {
    let mut settings = CliVaultSettings {
        pages_dir: "pages".to_owned(),
        journals_dir: "journals".to_owned(),
        is_org: false,
        preferred_workflow_later: false,
        default_home: None,
        favorites: Vec::new(),
    };
    let overlay = vault_root.join(".srx").join("logseq.toml");
    let Ok(bytes) = read_regular_capped(&overlay, 64 * 1024, "logseq.toml") else {
        return settings;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return settings;
    };
    let mut in_outliner = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_outliner = line == "[outliner]";
            continue;
        }
        if !in_outliner {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key == "favorites" {
            settings.favorites = parse_cli_toml_array(v);
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty()
            || val.contains("..")
            || val.contains('\\')
            || val.chars().any(srx_proto::is_invisible_or_control)
        {
            continue;
        }
        match key {
            "pages_directory" => {
                let seg = val.trim_matches('/');
                if is_valid_cli_vault_dir_segment(seg) {
                    settings.pages_dir = seg.to_owned();
                }
            }
            "journals_directory" => {
                let seg = val.trim_matches('/');
                if is_valid_cli_vault_dir_segment(seg) {
                    settings.journals_dir = seg.to_owned();
                }
            }
            "preferred_format" => settings.is_org = val.eq_ignore_ascii_case("org"),
            "preferred_workflow" => {
                let wf = val.to_ascii_lowercase();
                settings.preferred_workflow_later = matches!(wf.as_str(), "now" | "later");
            }
            "default_home" => settings.default_home = sanitize_cli_page_name(val),
            _ => {}
        }
    }
    if settings
        .pages_dir
        .eq_ignore_ascii_case(&settings.journals_dir)
    {
        settings.pages_dir = "pages".to_owned();
        settings.journals_dir = "journals".to_owned();
    }
    settings
}

fn read_cli_vault_dirs(vault_root: &Path) -> (String, String, bool) {
    let s = read_cli_vault_settings(vault_root);
    (s.pages_dir, s.journals_dir, s.is_org)
}

/// Returns vault-relative paths of pages above the outliner size cap, sorted and deduplicated.
///
/// The File Graph index skips any page above `MAX_OUTLINER_FILE_BYTES`, so these pages never
/// appear in `notes status`, `list`, `query`, or `read`. The scan mirrors the `srx-index`
/// vault walk: it honors the `.srx/logseq.toml` directories, recurses up to 16 levels, and skips
/// dot entries and symlinks. It returns an empty list for an unmarked folder, which the index
/// never scans.
fn oversized_vault_pages(vault_root: &Path) -> Vec<String> {
    fn walk(root: &Path, rel_prefix: &str, depth: usize, out: &mut Vec<String>) {
        if depth > 16 {
            return;
        }
        let dir = root.join(rel_prefix);
        if !std::fs::symlink_metadata(&dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        {
            return;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let rel = format!("{rel_prefix}/{name}");
            let Ok(meta) = std::fs::symlink_metadata(root.join(&rel)) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                walk(root, &rel, depth + 1, out);
            } else if meta.file_type().is_file() {
                let lower = name.to_ascii_lowercase();
                if (lower.ends_with(".md") || lower.ends_with(".org"))
                    && meta.len() > MAX_OUTLINER_FILE_BYTES as u64
                {
                    out.push(rel);
                }
            }
        }
    }
    if !is_marked_vault(vault_root) {
        return Vec::new();
    }
    let (pages_dir, journals_dir, _) = read_cli_vault_dirs(vault_root);
    let mut out = Vec::new();
    walk(vault_root, &pages_dir, 0, &mut out);
    if journals_dir != pages_dir {
        walk(vault_root, &journals_dir, 0, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

/// Writes a one-line `stderr` notice for vault pages the index skipped for exceeding the size cap.
///
/// Keeps `stdout` valid for `--json`. These pages are absent from `status`, `list`, `query`, and
/// `read` with no other signal, so the notice names them.
fn warn_if_oversized_pages(vault_root: &Path) {
    let oversized = oversized_vault_pages(vault_root);
    let Some(first) = oversized.first() else {
        return;
    };
    let cap_kib = MAX_OUTLINER_FILE_BYTES / 1024;
    if oversized.len() == 1 {
        eprintln!("note: 1 page above {cap_kib} KiB is not in the index: {first}");
    } else {
        eprintln!(
            "note: {} pages above {cap_kib} KiB are not in the index: {}",
            oversized.len(),
            oversized.join(", ")
        );
    }
}

fn toggle_cli_vault_favorite(vault_root: &Path, slug: &str) -> Result<(bool, Vec<String>), String> {
    let clean = sanitize_cli_page_name(slug)
        .ok_or_else(|| format!("invalid favorite page name: '{slug}'"))?;
    let srx_dir = vault_root.join(".srx");
    match std::fs::symlink_metadata(&srx_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("refusing non-directory or symlink .srx path".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&srx_dir).map_err(|err| format!("create .srx failed: {err}"))?;
        }
        Err(e) => return Err(format!("stat .srx failed: {e}")),
    }
    let cfg_path = srx_dir.join("logseq.toml");
    let existing = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
            }
            let bytes = read_regular_capped(&cfg_path, 64 * 1024, "logseq.toml")?;
            String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
    };

    let mut next_favs = read_cli_vault_settings(vault_root).favorites;
    let added = if let Some(pos) = next_favs
        .iter()
        .position(|f| f.eq_ignore_ascii_case(&clean))
    {
        next_favs.remove(pos);
        false
    } else {
        if next_favs.len() >= 64 {
            return Err("favorites limit (64) reached".to_owned());
        }
        next_favs.push(clean);
        true
    };

    let fav_line = format!(
        "favorites = [{}]",
        next_favs
            .iter()
            .map(|f| {
                let escaped = f.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen_outliner = false;
    let mut in_outliner = false;
    let mut replaced = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_outliner && !replaced {
                out_lines.push(fav_line.clone());
                replaced = true;
            }
            in_outliner = trimmed == "[outliner]";
            if in_outliner {
                seen_outliner = true;
            }
            out_lines.push(line.to_owned());
            continue;
        }
        if in_outliner {
            let key = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_once('=')
                .map(|(k, _)| k.trim());
            if key == Some("favorites") {
                if !replaced {
                    out_lines.push(fav_line.clone());
                    replaced = true;
                }
                continue;
            }
        }
        out_lines.push(line.to_owned());
    }
    if in_outliner && !replaced {
        out_lines.push(fav_line.clone());
    }
    if !seen_outliner {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(String::is_empty) {
            out_lines.push(String::new());
        }
        out_lines.push("[outliner]".to_owned());
        out_lines.push(fav_line);
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');

    use srx_sys::OsFs;
    let root = srx_sys::ensure_clean_dir(&srx_dir, "srx-config-dir")
        .map_err(|e| format!("prepare .srx failed: {e}"))?;
    let file_name = cfg_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid logseq.toml file name".to_owned())?;
    srx_sys::NativeFs
        .write_atomic_under(&root, file_name, rendered.as_bytes())
        .map_err(|e| format!("write logseq.toml failed: {e}"))?;
    Ok((added, next_favs))
}

#[allow(clippy::too_many_arguments)]
fn update_cli_vault_settings(
    vault_root: &Path,
    format: Option<&str>,
    workflow: Option<&str>,
    home: Option<Option<&str>>,
    pages_dir: Option<&str>,
    journals_dir: Option<&str>,
) -> Result<CliVaultSettings, String> {
    let existing = read_cli_vault_settings(vault_root);
    let mut final_pages = existing.pages_dir;
    let mut final_journals = existing.journals_dir;
    let mut updates: Vec<(String, Option<String>)> = Vec::new();
    if let Some(fmt) = format {
        if fmt.chars().any(srx_proto::is_invisible_or_control) {
            return Err("format contains forbidden control or invisible characters".to_owned());
        }
        let lower = fmt.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "markdown" | "org") {
            return Err("format must be 'markdown' or 'org'".to_owned());
        }
        updates.push(("preferred_format".to_owned(), Some(lower)));
    }
    if let Some(wf) = workflow {
        if wf.chars().any(srx_proto::is_invisible_or_control) {
            return Err("workflow contains forbidden control or invisible characters".to_owned());
        }
        let lower = wf.trim().to_ascii_lowercase();
        let norm = match lower.as_str() {
            "todo" => "todo",
            "now" | "later" => "now",
            _ => return Err("workflow must be 'todo', 'now', or 'later'".to_owned()),
        };
        updates.push(("preferred_workflow".to_owned(), Some(norm.to_owned())));
    }
    if let Some(home_opt) = home {
        match home_opt {
            None => updates.push(("default_home".to_owned(), None)),
            Some(raw_home) => {
                let Some(clean) = sanitize_cli_page_name(raw_home) else {
                    return Err("invalid default_home page name".to_owned());
                };
                if matches!(
                    srx_policy::SecretMatcher::scan(
                        &srx_policy::LinearSecretMatcher::default(),
                        clean.as_bytes()
                    ),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) {
                    return Err("secret detected in default_home; blocked".to_owned());
                }
                updates.push(("default_home".to_owned(), Some(clean)));
            }
        }
    }
    if let Some(pd) = pages_dir {
        if pd.chars().any(srx_proto::is_invisible_or_control) {
            return Err("invalid pages_directory segment".to_owned());
        }
        let t = pd.trim();
        if !is_valid_cli_vault_dir_segment(t) {
            return Err("invalid pages_directory segment".to_owned());
        }
        final_pages = t.to_owned();
        updates.push(("pages_directory".to_owned(), Some(t.to_owned())));
    }
    if let Some(jd) = journals_dir {
        if jd.chars().any(srx_proto::is_invisible_or_control) {
            return Err("invalid journals_directory segment".to_owned());
        }
        let t = jd.trim();
        if !is_valid_cli_vault_dir_segment(t) {
            return Err("invalid journals_directory segment".to_owned());
        }
        final_journals = t.to_owned();
        updates.push(("journals_directory".to_owned(), Some(t.to_owned())));
    }
    if final_pages.eq_ignore_ascii_case(&final_journals) {
        return Err("pages_directory and journals_directory must differ".to_owned());
    }

    use srx_sys::OsFs;
    let srx_dir = vault_root.join(".srx");
    let root = srx_sys::ensure_clean_dir(&srx_dir, "srx-config-dir")
        .map_err(|e| format!("prepare .srx failed: {e}"))?;
    let cfg_path = srx_dir.join("logseq.toml");
    let raw = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
            }
            let bytes = read_regular_capped(&cfg_path, 64 * 1024, "logseq.toml")?;
            String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
    };
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen_outliner = false;
    let mut in_outliner = false;
    let mut handled: Vec<bool> = vec![false; updates.len()];
    let flush_missing = |out: &mut Vec<String>, handled: &mut [bool]| {
        for (idx, (k, v_opt)) in updates.iter().enumerate() {
            if !handled[idx]
                && let Some(v) = v_opt
            {
                out.push(format!("{k} = \"{v}\""));
            }
            handled[idx] = true;
        }
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_outliner {
                flush_missing(&mut out_lines, &mut handled);
            }
            in_outliner = trimmed == "[outliner]";
            if in_outliner {
                seen_outliner = true;
            }
            out_lines.push(line.to_owned());
            continue;
        }
        if in_outliner
            && let Some((k, _)) = line.split_once('=')
            && let Some(pos) = updates.iter().position(|(uk, _)| uk == k.trim())
        {
            handled[pos] = true;
            if let Some(val) = &updates[pos].1 {
                out_lines.push(format!("{} = \"{val}\"", updates[pos].0));
            }
            continue;
        }
        out_lines.push(line.to_owned());
    }
    if in_outliner {
        flush_missing(&mut out_lines, &mut handled);
    }
    if !seen_outliner {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(String::is_empty) {
            out_lines.push(String::new());
        }
        out_lines.push("[outliner]".to_owned());
        flush_missing(&mut out_lines, &mut handled);
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');

    let file_name = cfg_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid logseq.toml file name".to_owned())?;
    srx_sys::NativeFs
        .write_atomic_under(&root, file_name, rendered.as_bytes())
        .map_err(|e| format!("write logseq.toml failed: {e}"))?;
    Ok(read_cli_vault_settings(vault_root))
}

fn is_valid_cli_macro_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "embed"
            | "embed-code"
            | "embed-thread"
            | "embed-terminal"
            | "cloze"
            | "query"
            | "video"
            | "renderer"
    )
}

fn is_safe_cli_macro_template(tpl: &str) -> bool {
    if tpl.is_empty() || tpl.len() > 256 {
        return false;
    }
    if tpl.contains('\n')
        || tpl.contains('\r')
        || tpl.contains('<')
        || tpl.contains('>')
        || tpl.chars().any(srx_proto::is_invisible_or_control)
    {
        return false;
    }
    let lower = tpl.to_ascii_lowercase();
    !lower.contains("javascript:") && !lower.contains("data:")
}

fn read_cli_vault_macros(vault_root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let overlay = vault_root.join(".srx").join("logseq.toml");
    let Ok(bytes) = read_regular_capped(&overlay, 64 * 1024, "logseq.toml") else {
        return out;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return out;
    };
    let mut in_macros = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_macros = trimmed == "[outliner.macros]";
            continue;
        }
        if !in_macros || out.len() >= 64 {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().trim_matches('"').trim_matches('\'');
        let val_raw = v.trim();
        let val = if let Some(inner) = val_raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            inner.replace("\\\"", "\"").replace("\\\\", "\\")
        } else if let Some(inner) = val_raw
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            inner.to_owned()
        } else {
            continue;
        };
        if is_valid_cli_macro_name(key) && is_safe_cli_macro_template(&val) {
            out.insert(key.to_ascii_lowercase(), val);
        }
    }
    out
}

fn upsert_cli_vault_macro(
    vault_root: &Path,
    name: &str,
    template: Option<&str>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let trimmed_name = name.trim();
    if !is_valid_cli_macro_name(trimmed_name) {
        return Err("invalid or reserved macro name".to_owned());
    }
    let lower = trimmed_name.to_ascii_lowercase();
    let existing = read_cli_vault_macros(vault_root);
    let clean_tpl = match template.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(tpl) => {
            if !is_safe_cli_macro_template(tpl) {
                return Err(
                    "unsafe macro template (max 256 bytes, single-line, no HTML/script/BiDi)"
                        .to_owned(),
                );
            }
            if matches!(
                srx_policy::SecretMatcher::scan(
                    &srx_policy::LinearSecretMatcher::default(),
                    tpl.as_bytes()
                ),
                srx_policy::ScrubStatus::SecretFound { .. }
            ) {
                return Err("secret detected in macro template; blocked".to_owned());
            }
            if !existing.contains_key(&lower) && existing.len() >= 64 {
                return Err("macros limit (64) reached".to_owned());
            }
            Some(tpl)
        }
    };

    use srx_sys::OsFs;
    let srx_dir = vault_root.join(".srx");
    let root = srx_sys::ensure_clean_dir(&srx_dir, "srx-config-dir")
        .map_err(|e| format!("prepare .srx failed: {e}"))?;
    let cfg_path = srx_dir.join("logseq.toml");
    let raw = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
            }
            let bytes = read_regular_capped(&cfg_path, 64 * 1024, "logseq.toml")?;
            String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
    };
    let escape_val = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen_macros = false;
    let mut in_macros = false;
    let mut replaced = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_macros && !replaced {
                if let Some(val) = clean_tpl {
                    out_lines.push(format!("{lower} = \"{}\"", escape_val(val)));
                }
                replaced = true;
            }
            in_macros = trimmed == "[outliner.macros]";
            if in_macros {
                seen_macros = true;
            }
            out_lines.push(line.to_owned());
            continue;
        }
        if in_macros
            && let Some((k, _)) = line.split_once('=')
            && k.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .eq_ignore_ascii_case(&lower)
        {
            if !replaced {
                if let Some(val) = clean_tpl {
                    out_lines.push(format!("{lower} = \"{}\"", escape_val(val)));
                }
                replaced = true;
            }
            continue;
        }
        out_lines.push(line.to_owned());
    }
    if in_macros
        && !replaced
        && let Some(val) = clean_tpl
    {
        out_lines.push(format!("{lower} = \"{}\"", escape_val(val)));
    }
    if !seen_macros && let Some(val) = clean_tpl {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(String::is_empty) {
            out_lines.push(String::new());
        }
        out_lines.push("[outliner.macros]".to_owned());
        out_lines.push(format!("{lower} = \"{}\"", escape_val(val)));
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');

    let file_name = cfg_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid logseq.toml file name".to_owned())?;
    srx_sys::NativeFs
        .write_atomic_under(&root, file_name, rendered.as_bytes())
        .map_err(|e| format!("write logseq.toml failed: {e}"))?;
    Ok(read_cli_vault_macros(vault_root))
}

fn journal_rel_path_for_vault(
    vault_root: Option<&Path>,
    date_override: Option<&str>,
) -> Result<String, String> {
    let (journals_dir, ext) = match vault_root {
        Some(root) => {
            let (_, j, is_org) = read_cli_vault_dirs(root);
            (j, if is_org { "org" } else { "md" })
        }
        None => ("journals".to_owned(), "md"),
    };
    let now_local_secs = || {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        secs.saturating_add(srx_sys::timezone::local_offset_secs_at(secs))
    };
    if let Some(raw) = date_override {
        let lower = raw.trim().to_ascii_lowercase();
        let delta = match lower.as_str() {
            "today" => Some(0i64),
            "yesterday" => Some(-1i64),
            "tomorrow" => Some(1i64),
            _ => None,
        };
        if let Some(d_off) = delta {
            let shifted = now_local_secs().saturating_add(d_off * 86_400).max(0) as u64;
            let (y, m, d) = unix_secs_to_utc_ymd(shifted);
            return Ok(format!("{journals_dir}/{y:04}_{m:02}_{d:02}.{ext}"));
        }
        let normalized = raw.trim().replace('-', "_");
        let parts: Vec<&str> = normalized.split('_').collect();
        if parts.len() != 3
            || parts[0].len() != 4
            || parts[1].len() != 2
            || parts[2].len() != 2
            || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!(
                "invalid --date '{raw}'; expected today|yesterday|tomorrow|YYYY-MM-DD|YYYY_MM_DD"
            ));
        }
        return Ok(format!("{journals_dir}/{normalized}.{ext}"));
    }
    let local_secs = now_local_secs().max(0) as u64;
    let (y, m, d) = unix_secs_to_utc_ymd(local_secs);
    Ok(format!("{journals_dir}/{y:04}_{m:02}_{d:02}.{ext}"))
}

/// Formats `journals/YYYY_MM_DD.md` for an explicit date or current local day (UTC fallback).
#[cfg(test)]
pub fn journal_rel_path(date_override: Option<&str>) -> Result<String, String> {
    journal_rel_path_for_vault(None, date_override)
}

fn is_marked_vault(root: &Path) -> bool {
    std::fs::symlink_metadata(root.join(".srx").join("vault.toml"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        || std::fs::symlink_metadata(root.join("logseq").join("config.edn"))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

/// Returns the one-line hint for an empty notes result from an unmarked folder.
///
/// Returns `None` when the folder carries `.srx/vault.toml` or `logseq/config.edn`,
/// or when the result is not empty.
fn unmarked_vault_hint(root: &Path, empty_result: bool) -> Option<String> {
    if !empty_result || is_marked_vault(root) {
        return None;
    }
    Some(format!(
        "note: {} is not a marked notes vault. Add .srx/vault.toml or logseq/config.edn to it, and keep the notes in pages/ or journals/.",
        root.display()
    ))
}

/// Writes the unmarked-vault hint to `stderr`, so `stdout` keeps valid `--json`.
fn warn_if_unmarked_vault(root: &Path, empty_result: bool) {
    if let Some(hint) = unmarked_vault_hint(root, empty_result) {
        eprintln!("{hint}");
    }
}

/// Upper bound on vault note files scanned for the case-collision check.
///
/// Matches the index vault cap (`srx-index` DEFAULT_MAX_VAULT_FILES).
const VAULT_COLLISION_SCAN_LIMIT: usize = 10_000;

/// Derives the bare page slug for a vault note path, mirroring the index.
///
/// See `srx-index` `page_slug_from_rel_path` and `design/outliner.md` section 3.
fn cli_page_slug_from_rel(rel_path: &str, pages_dir: &str, journals_dir: &str) -> Option<String> {
    let normalized = rel_path.replace('\\', "/");
    let stripped = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
        .unwrap_or(&normalized);
    let pages_prefix = format!("{pages_dir}/");
    let journals_prefix = format!("{journals_dir}/");
    let stripped_root = stripped
        .strip_prefix(pages_prefix.as_str())
        .or_else(|| stripped.strip_prefix(journals_prefix.as_str()))
        .unwrap_or(stripped);
    let no_ext = stripped_root
        .strip_suffix(".md")
        .or_else(|| stripped_root.strip_suffix(".org"))
        .unwrap_or(stripped_root);
    let base = no_ext.rsplit('/').next().unwrap_or(no_ext);
    normalize_page_slug(no_ext)
        .or_else(|_| normalize_page_slug(base))
        .ok()
}

/// Collects vault-relative `.md` and `.org` note paths under `dir`, symlink-safe and capped.
fn collect_cli_note_rel_paths(dir: &Path, prefix: &str, depth: u8, out: &mut Vec<String>) {
    if out.len() >= VAULT_COLLISION_SCAN_LIMIT || depth > 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= VAULT_COLLISION_SCAN_LIMIT {
            break;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.file_type().is_dir() {
            collect_cli_note_rel_paths(&entry.path(), &rel, depth.saturating_add(1), out);
        } else if meta.file_type().is_file() && (name.ends_with(".md") || name.ends_with(".org")) {
            out.push(rel);
        }
    }
}

/// Finds vault note files whose derived slug collides case-insensitively.
///
/// Returns `(slug, sorted distinct rel_paths)` for each slug that two or more files share.
/// On a case-sensitive disk all these files exist, but the index keeps one page only
/// (`UNIQUE (vault_id, slug)`, `design/outliner.md` Cross-OS slug hygiene).
fn vault_slug_collisions(root: &Path) -> Vec<(String, Vec<String>)> {
    let (pages_dir, journals_dir, _) = read_cli_vault_dirs(root);
    let mut rels: Vec<String> = Vec::new();
    collect_cli_note_rel_paths(&root.join(&pages_dir), &pages_dir, 0, &mut rels);
    if !journals_dir.eq_ignore_ascii_case(&pages_dir) {
        collect_cli_note_rel_paths(&root.join(&journals_dir), &journals_dir, 0, &mut rels);
    }
    let mut groups: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for rel in rels {
        if let Some(slug) = cli_page_slug_from_rel(&rel, &pages_dir, &journals_dir) {
            groups.entry(slug).or_default().insert(rel);
        }
    }
    groups
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .map(|(slug, paths)| (slug, paths.into_iter().collect()))
        .collect()
}

/// Writes case-collision diagnostics to `stderr`, so `stdout` keeps valid `--json`.
///
/// The index stores one page per slug, so it drops the other files without a message.
fn warn_if_slug_collisions(root: &Path) {
    for (slug, paths) in vault_slug_collisions(root) {
        eprintln!(
            "note: slug collision. {} files share slug '{}'; the index keeps one page only: {}",
            paths.len(),
            slug,
            paths.join(", ")
        );
    }
}

fn emit_json_or_text<T: serde::Serialize>(resp: &T, json: bool, human: &str) -> Result<(), String> {
    let val = serde_json::to_value(resp).map_err(|e| e.to_string())?;
    print_or_json(&val, json, human)
}

/// Executes `srx journal`.
pub fn cmd_journal(action: JournalAction, global_json: bool) -> Result<ExitCode, String> {
    match action {
        JournalAction::List { limit, vault, json } => {
            let root = resolve_vault_root(vault)?;
            let cap = limit.clamp(1, 64);
            let settings = read_cli_vault_settings(&root);
            let entries = collect_cli_journal_list(&root, &settings.journals_dir, cap);
            let payload = serde_json::Value::Array(
                entries
                    .iter()
                    .map(|(date, rel, preview)| {
                        serde_json::json!({
                            "date": date,
                            "rel_path": rel,
                            "preview": preview,
                        })
                    })
                    .collect(),
            );
            let human = if entries.is_empty() {
                "No journal entries found.".to_owned()
            } else {
                entries
                    .iter()
                    .map(|(date, rel, preview)| {
                        if preview.is_empty() {
                            format!("{date}  {rel}")
                        } else {
                            format!("{date}  {rel}  {preview}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        JournalAction::Open {
            vault,
            date,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let rel = journal_rel_path_for_vault(Some(&root), date.as_deref())?;
            let marked = is_marked_vault(&root);
            let status = if marked {
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let req = GraphStatusReq {
                    vault_root: root.to_string_lossy().into_owned(),
                };
                Some(
                    rpc_call_structured::<_, GraphStatusResp>(
                        &dir,
                        SocketPlane::Client,
                        CMD_GRAPH_STATUS,
                        &req,
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let target = root.join(&rel);
            let content = match std::fs::symlink_metadata(&target) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    let bytes = read_regular_capped(&target, MAX_JOURNAL_FILE_BYTES, &rel)?;
                    Some(String::from_utf8_lossy(&bytes).into_owned())
                }
                Ok(_) => return Err(format!("journal path is not a regular file: {rel}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("stat {rel}: {e}")),
            };
            let payload = serde_json::json!({
                "vault_root": root.to_string_lossy(),
                "journal_rel_path": rel,
                "vault_marked": marked,
                "exists": content.is_some(),
                "content": content,
                "graph_status": status,
            });
            let human = match payload["content"].as_str() {
                Some(body) if !body.is_empty() => format!(
                    "journal: {} (vault_marked={marked})\n{body}",
                    payload["journal_rel_path"].as_str().unwrap_or("")
                ),
                _ => format!(
                    "journal: {} (vault_marked={marked})",
                    payload["journal_rel_path"].as_str().unwrap_or("")
                ),
            };
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        JournalAction::Append {
            text,
            vault,
            date,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let rel = journal_rel_path_for_vault(Some(&root), date.as_deref())?;
            let target = root.join(&rel);
            let dir = state_dir.unwrap_or_else(default_state_dir);
            // A concurrent append, or an edit by another window, changes the file
            // between the read and the hash-guarded write, so the daemon reports a
            // conflict. The append always goes at the end of the file, so a bounded
            // re-read and retry adds the line after the other change.
            const MAX_APPEND_ATTEMPTS: u32 = 10;
            let mut last_resp: Option<OutlinerPatchFileResp> = None;
            for attempt in 0..MAX_APPEND_ATTEMPTS {
                let current_bytes = match std::fs::symlink_metadata(&target) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                        read_regular_capped(&target, MAX_JOURNAL_FILE_BYTES, &rel)?
                    }
                    Ok(_) => return Err(format!("journal path is not a regular file: {rel}")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(format!("stat {rel}: {e}")),
                };
                let expected_blake3 = *blake3::hash(&current_bytes).as_bytes();
                let end_byte = current_bytes.len() as u64;
                let prefix = if current_bytes.is_empty() || current_bytes.ends_with(b"\n") {
                    ""
                } else {
                    "\n"
                };
                let replacement = format!("{prefix}- {text}\n");
                let req = OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: rel.clone(),
                    expected_blake3,
                    edits: vec![OutlinerPatchOp {
                        start_byte: end_byte,
                        end_byte,
                        replacement,
                    }],
                };
                let attempt_resp: OutlinerPatchFileResp =
                    rpc_call_structured(&dir, SocketPlane::Client, CMD_OUTLINER_PATCH_FILE, &req)
                        .map_err(|e| e.to_string())?;
                let retry = attempt_resp.conflict && attempt + 1 < MAX_APPEND_ATTEMPTS;
                last_resp = Some(attempt_resp);
                if !retry {
                    break;
                }
                // The process id gives each command a different wait, so that commands
                // that started together do not collide again.
                let wait_ms = u64::from(attempt + 1) * 5 + u64::from(std::process::id() % 23);
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            }
            let resp = last_resp.ok_or_else(|| "journal append made no attempt".to_owned())?;
            let human = if resp.conflict {
                format!("journal append conflict on {rel}: reload and retry")
            } else if let Some(diag) = resp.diagnostic.as_deref() {
                format!("journal append paused on {rel}: {diag}")
            } else {
                format!("journal appended to {rel} ({} bytes)", resp.bytes_written)
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

#[derive(Debug, Clone)]
struct CliTemplate {
    name: String,
    include_parent: bool,
    lines: Vec<(usize, String)>,
}

fn expand_cli_template_placeholders(body: &str, today_secs: u64) -> String {
    let fmt_day = |delta_days: i64| -> String {
        let shifted = (today_secs as i64)
            .saturating_add(delta_days.saturating_mul(86_400))
            .max(0) as u64;
        let (y, m, d) = unix_secs_to_utc_ymd(shifted);
        format!("[[{y:04}-{m:02}-{d:02}]]")
    };
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("<%") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("%>") else {
            out.push_str(&rest[open..]);
            return out;
        };
        match after[..close].trim().to_ascii_lowercase().as_str() {
            "today" => out.push_str(&fmt_day(0)),
            "tomorrow" => out.push_str(&fmt_day(1)),
            "yesterday" => out.push_str(&fmt_day(-1)),
            _ => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

fn parse_cli_block_line(line: &str, is_org: bool) -> Option<(usize, &str)> {
    if is_org {
        let stars = line.bytes().take_while(|&b| b == b'*').count();
        if stars > 0 && stars <= 16 && line.as_bytes().get(stars) == Some(&b' ') {
            return Some((stars - 1, &line[stars + 1..]));
        }
        return None;
    }
    let indent = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let rest = &line[indent..];
    let body = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))?;
    Some((indent / 2, body))
}

fn extract_cli_templates(text: &str, is_org: bool) -> Vec<CliTemplate> {
    struct RawBlock<'a> {
        depth: usize,
        body: &'a str,
        template_name: Option<String>,
        include_parent: bool,
    }
    let mut blocks: Vec<RawBlock<'_>> = Vec::new();
    for raw in text.lines() {
        let no_cr = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some((depth, body)) = parse_cli_block_line(no_cr, is_org) {
            blocks.push(RawBlock {
                depth,
                body,
                template_name: None,
                include_parent: true,
            });
            continue;
        }
        let trimmed = no_cr.trim();
        if let Some(last) = blocks.last_mut() {
            if let Some(val) = trimmed.strip_prefix("template::") {
                let name = val.trim();
                if !name.is_empty() && name.chars().count() <= 128 {
                    last.template_name = Some(name.to_owned());
                }
            } else if let Some(val) = trimmed.strip_prefix("template-including-parent::")
                && val.trim().eq_ignore_ascii_case("false")
            {
                last.include_parent = false;
            }
        }
    }
    let mut out = Vec::new();
    for (idx, blk) in blocks.iter().enumerate() {
        let Some(name) = blk.template_name.as_ref() else {
            continue;
        };
        let mut lines = Vec::new();
        if blk.include_parent {
            lines.push((0usize, blk.body.trim().to_owned()));
        }
        for child in blocks.iter().skip(idx + 1).take(63) {
            if child.depth <= blk.depth {
                break;
            }
            let raw_rel = child.depth - blk.depth;
            let rel = if blk.include_parent {
                raw_rel
            } else {
                raw_rel.saturating_sub(1)
            };
            lines.push((rel, child.body.trim().to_owned()));
        }
        if !lines.is_empty() {
            out.push(CliTemplate {
                name: name.clone(),
                include_parent: blk.include_parent,
                lines,
            });
        }
    }
    out
}

fn insert_cli_template_after_block(
    text: &str,
    is_org: bool,
    target_block: usize,
    tpl: &CliTemplate,
    today_secs: u64,
) -> Option<(u64, u64, String)> {
    let mut offset = 0usize;
    let mut cur_idx = 0usize;
    let mut found_depth: Option<usize> = None;
    let mut insert_at = text.len();
    for seg in text.split_inclusive('\n') {
        let no_nl = seg
            .strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg);
        if let Some((depth, _)) = parse_cli_block_line(no_nl, is_org) {
            if let Some(base_d) = found_depth {
                if depth <= base_d {
                    insert_at = offset;
                    break;
                }
            } else if cur_idx == target_block {
                found_depth = Some(depth);
                insert_at = offset + seg.len();
            }
            cur_idx += 1;
        }
        offset += seg.len();
    }
    let base_depth = found_depth?;
    let mut out = String::new();
    if insert_at > 0 && text.as_bytes().get(insert_at - 1) != Some(&b'\n') {
        out.push('\n');
    }
    for (rel_depth, raw_body) in &tpl.lines {
        let expanded = expand_cli_template_placeholders(raw_body, today_secs);
        let depth = base_depth.saturating_add(*rel_depth);
        if is_org {
            let stars = (depth + 1).clamp(1, 16);
            for _ in 0..stars {
                out.push('*');
            }
            out.push(' ');
        } else {
            out.push_str(&"  ".repeat(depth));
            out.push_str("- ");
        }
        out.push_str(&expanded);
        out.push('\n');
    }
    Some((insert_at as u64, insert_at as u64, out))
}

/// Executes `srx notes`.
pub fn cmd_notes(action: NotesAction, global_json: bool) -> Result<ExitCode, String> {
    match action {
        NotesAction::Status {
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphStatusResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_STATUS,
                &GraphStatusReq {
                    vault_root: root.to_string_lossy().into_owned(),
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes status: pages={} blocks={} bullet={} prose={} worker_active={}",
                resp.page_count,
                resp.block_count,
                resp.bullet_page_count,
                resp.prose_page_count,
                resp.worker_active
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            warn_if_unmarked_vault(&root, resp.page_count == 0);
            warn_if_oversized_pages(&root);
            warn_if_slug_collisions(&root);
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::List {
            vault,
            namespace,
            limit,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphPageListResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_PAGE_LIST,
                &GraphPageListReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    namespace_prefix: namespace,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!("notes list: {} page(s)", resp.pages.len());
            emit_json_or_text(&resp, json || global_json, &human)?;
            warn_if_unmarked_vault(&root, resp.pages.is_empty());
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Read {
            target,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphResolveRefResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_RESOLVE_REF,
                &GraphResolveRefReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    ref_expr: target,
                    max_depth: 4,
                },
            )
            .map_err(|e| e.to_string())?;
            let found = resp.target.is_some();
            let human = match &resp.target {
                Some(t) => format!("{} ({}): {}", t.slug, t.rel_path, t.body_redacted),
                None => resp
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "reference not found".to_owned()),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            warn_if_unmarked_vault(&root, !found);
            Ok(if found {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        NotesAction::Backlinks {
            slug,
            unlinked,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphBacklinksResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_BACKLINKS,
                &GraphBacklinksReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    target_slug: slug,
                    include_unlinked: unlinked,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!("notes backlinks: {} hit(s)", resp.hits.len());
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Query {
            expr,
            limit,
            table,
            sort,
            desc,
            cols,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphQueryResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_QUERY,
                &GraphQueryReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    query_expr: expr,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = match &resp.diagnostic {
                Some(d) => format!("query diagnostic [{}]: {}", d.code, d.message),
                None if table => {
                    format_cli_query_table(&resp.rows, sort.as_deref(), desc, cols.as_deref())?
                }
                None => format!("notes query: {} row(s)", resp.rows.len()),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Datalog {
            expr,
            preset,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let parsed_preset = match preset.as_deref() {
                None => None,
                Some(raw) => Some(match raw.to_ascii_lowercase().as_str() {
                    "table" => DatalogResultPreset::Table,
                    "list" => DatalogResultPreset::List,
                    "compact" => DatalogResultPreset::Compact,
                    "count" => DatalogResultPreset::Count,
                    other => {
                        return Err(format!(
                            "invalid --preset '{other}' (expected table|list|compact|count)"
                        ));
                    }
                }),
            };
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphDatalogQueryResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_DATALOG_QUERY,
                &GraphDatalogQueryReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    query_expr: expr,
                    preset: parsed_preset,
                    limit,
                    cursor: None,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = match &resp.diagnostic {
                Some(d) => format!("datalog diagnostic [{}]: {}", d.code, d.message),
                None => format!(
                    "notes datalog: {} total, {} returned (strata={}, joins={}, depth={})",
                    resp.total_count,
                    resp.rows.len(),
                    resp.strata_used,
                    resp.joins_used,
                    resp.recursive_depth
                ),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Reindex {
            path,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let digest = match std::fs::symlink_metadata(&full) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                    let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
                    *blake3::hash(&bytes).as_bytes()
                }
                Ok(_) => return Err(format!("reindex target is not a regular file: {path}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => [0u8; 32],
                Err(e) => return Err(format!("stat {path}: {e}")),
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphReindexPathResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_REINDEX_PATH,
                &GraphReindexPathReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3: digest,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes reindex {path}: blocks={} links={} props={} removed={} rev={}",
                resp.blocks_indexed,
                resp.links_indexed,
                resp.props_indexed,
                resp.removed,
                resp.graph_rev
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::ToggleTask {
            path,
            block_idx,
            later_now,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let Some(patch_op) = compute_cli_toggle_task_op(&text, block_idx, later_now) else {
                return Err(format!(
                    "bullet block index {block_idx} not found in {path}"
                ));
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![patch_op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = if let Some(diag) = resp.diagnostic.as_deref() {
                format!("notes toggle-task {path}#{block_idx} not saved: {diag}")
            } else {
                format!(
                    "notes toggle-task {path}#{block_idx}: conflict={} bytes={}",
                    resp.conflict, resp.bytes_written
                )
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if outliner_patch_write_blocked(&resp) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Rename {
            path,
            new_title,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let req = build_cli_rename_page_req(&root, &path, &new_title)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerRenamePageResp =
                rpc_call_structured(&dir, SocketPlane::Client, CMD_OUTLINER_RENAME_PAGE, &req)
                    .map_err(|e| e.to_string())?;
            let human = format!(
                "notes rename {path} -> {}: conflict={} updated_files={}",
                resp.new_rel_path, resp.conflict, resp.updated_files
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Delete {
            path,
            confirm,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let req = build_cli_delete_page_req(&root, &path, &confirm)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerDeletePageResp =
                rpc_call_structured(&dir, SocketPlane::Client, CMD_OUTLINER_DELETE_PAGE, &req)
                    .map_err(|e| e.to_string())?;
            let human = format!(
                "notes delete {path}: deleted={} conflict={} broken_backlink_count={}",
                resp.deleted, resp.conflict, resp.broken_backlink_count
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(
                if !resp.deleted || resp.conflict || resp.diagnostic.is_some() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                },
            )
        }
        NotesAction::Plan {
            path,
            block_idx,
            kind,
            date,
            repeater,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let is_deadline = match kind.trim().to_ascii_lowercase().as_str() {
                "scheduled" => false,
                "deadline" => true,
                _ => return Err("--kind must be 'scheduled' or 'deadline'".to_owned()),
            };
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let op = compute_cli_plan_op(
                &text,
                path.ends_with(".org"),
                block_idx,
                is_deadline,
                date.as_deref(),
                repeater.as_deref(),
            )?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes plan {path}#{block_idx}: conflict={} bytes={}",
                resp.conflict, resp.bytes_written
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Property {
            path,
            block_idx,
            key,
            value,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let op = compute_cli_property_op(
                &text,
                path.ends_with(".org"),
                block_idx,
                &key,
                value.as_deref(),
            )?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes property {path}#{block_idx}: conflict={} bytes={}",
                resp.conflict, resp.bytes_written
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::PageProp {
            path,
            key,
            value,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let op = compute_cli_page_property_op(
                &text,
                path.ends_with(".org"),
                &key,
                value.as_deref(),
            )?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes page-prop {path}: conflict={} bytes={}",
                resp.conflict, resp.bytes_written
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::InsertBlock {
            path,
            block,
            child,
            text: body_text,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let op = compute_cli_insert_block_op(
                &text,
                path.ends_with(".org"),
                block,
                child,
                &body_text,
            )?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes insert-block {path}: conflict={} bytes={}",
                resp.conflict, resp.bytes_written
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Export {
            path,
            format,
            zoom,
            vault,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let plain_text = match format.trim().to_ascii_lowercase().as_str() {
                "md" | "markdown" => false,
                "txt" | "text" => true,
                _ => return Err("invalid export format (use md or txt)".to_owned()),
            };
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let exported = export_cli_clean_note(&text, path.ends_with(".org"), zoom, plain_text)?;
            let payload = serde_json::json!({
                "path": path,
                "format": if plain_text { "txt" } else { "md" },
                "zoom": zoom,
                "content": exported,
            });
            print_or_json(&payload, json || global_json, &exported)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Transclude {
            path,
            max_depth,
            vault,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let resolved = resolve_cli_vault_transclusions(&root, &path, max_depth)?;
            let entries: Vec<serde_json::Value> = resolved
                .iter()
                .map(|(k, v)| {
                    serde_json::json!({
                        "key": k,
                        "rel_path": v.rel_path,
                        "text": v.text,
                        "secret_redacted": v.secret_redacted,
                    })
                })
                .collect();
            let human = if resolved.is_empty() {
                "No transclusions found.\n".to_owned()
            } else {
                let mut buf = String::new();
                for (k, v) in &resolved {
                    buf.push_str(&format!(
                        "{k} -> {}: {}\n",
                        v.rel_path,
                        v.text.replace('\n', " | ")
                    ));
                }
                buf
            };
            let payload = serde_json::json!({
                "path": path,
                "max_depth": max_depth.clamp(1, 4),
                "transclusions": entries,
            });
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Aliases {
            resolve,
            unlinked,
            vault,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            if let Some(target) = resolve {
                let resolved = resolve_cli_vault_alias(&root, &target);
                let payload = serde_json::json!({
                    "query": target,
                    "resolved": resolved,
                });
                let human = match &resolved {
                    Some(rel) => format!("{target} -> {rel}\n"),
                    None => format!("No page or alias found for '{target}'.\n"),
                };
                print_or_json(&payload, json || global_json, &human)?;
            } else if let Some(target) = unlinked {
                let hits = find_cli_unlinked_alias_mentions(&root, &target)?;
                let entries: Vec<serde_json::Value> = hits
                    .iter()
                    .map(|h| {
                        serde_json::json!({
                            "src_rel_path": h.src_rel_path,
                            "block_idx": h.block_idx,
                            "alias": h.alias,
                            "snippet": h.snippet,
                        })
                    })
                    .collect();
                let human = if hits.is_empty() {
                    "No unlinked alias mentions found.\n".to_owned()
                } else {
                    let mut buf = String::new();
                    for h in &hits {
                        buf.push_str(&format!(
                            "{}#{} ({}): {}\n",
                            h.src_rel_path, h.block_idx, h.alias, h.snippet
                        ));
                    }
                    buf
                };
                let payload = serde_json::json!({
                    "target": target,
                    "mentions": entries,
                });
                print_or_json(&payload, json || global_json, &human)?;
            } else {
                let aliases = list_cli_vault_aliases(&root);
                let human = if aliases.is_empty() {
                    "No page aliases found.\n".to_owned()
                } else {
                    let mut buf = String::new();
                    for (a, rel) in &aliases {
                        buf.push_str(&format!("{a} -> {rel}\n"));
                    }
                    buf
                };
                let payload = serde_json::json!({ "aliases": aliases });
                print_or_json(&payload, json || global_json, &human)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Hierarchy {
            prefix,
            vault,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let h = cli_collect_namespace_hierarchy(&root, prefix.as_deref().unwrap_or(""));
            let crumbs_json: Vec<serde_json::Value> = h
                .breadcrumbs
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "label": c.label,
                        "full_slug": c.full_slug,
                    })
                })
                .collect();
            let children_json: Vec<serde_json::Value> = h
                .children
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "slug": n.slug,
                        "rel_path": n.rel_path,
                        "leaf": n.leaf,
                        "depth": n.depth,
                        "direct_child": n.direct_child,
                    })
                })
                .collect();
            let human = cli_format_namespace_hierarchy(&h);
            let payload = serde_json::json!({
                "prefix": h.prefix,
                "breadcrumbs": crumbs_json,
                "children": children_json,
            });
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Whiteboard { action } => match action {
            WhiteboardCliAction::Load {
                slug,
                vault,
                state_dir,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "whiteboard {}: exists={} bytes={}",
                    resp.rel_path,
                    resp.exists,
                    resp.yaml_body.len()
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            WhiteboardCliAction::Add {
                slug,
                kind,
                label,
                target,
                vault,
                state_dir,
                json,
            } => {
                let parsed_kind = srx_kit::WhiteboardShapeKind::parse(&kind)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug: slug.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let mut doc = if current.exists {
                    srx_kit::parse_whiteboard_yaml(&current.yaml_body)?
                } else {
                    srx_kit::WhiteboardDocument {
                        version: 1,
                        title: slug.clone(),
                        shapes: Vec::new(),
                    }
                };
                let idx = doc.shapes.len() + 1;
                doc.shapes.push(srx_kit::WhiteboardShape {
                    id: format!("s{idx}"),
                    kind: parsed_kind,
                    x_bp: u16::try_from(500 + ((idx - 1) % 5) * 1800).unwrap_or(8_500),
                    y_bp: u16::try_from(500 + ((idx - 1) / 5) * 1400).unwrap_or(8_500),
                    w_bp: 1_600,
                    h_bp: 900,
                    label,
                    target,
                    from_id: None,
                    to_id: None,
                    color: None,
                });
                let yaml_body = srx_kit::render_whiteboard_yaml(&doc)?;
                let resp: WhiteboardPatchResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_PATCH,
                    &WhiteboardPatchReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "whiteboard {}: shapes={} conflict={} secret_blocked={}",
                    resp.rel_path, resp.shape_count, resp.conflict, resp.secret_blocked
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(if resp.conflict || resp.secret_blocked {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
            WhiteboardCliAction::ImportEdn {
                file,
                slug,
                vault,
                state_dir,
                json,
            } => {
                let bytes =
                    read_regular_capped(&file, srx_kit::MAX_WHITEBOARD_BYTES, "whiteboard EDN")?;
                let raw = String::from_utf8(bytes)
                    .map_err(|_| "EDN whiteboard file must be valid UTF-8".to_owned())?;
                let (doc, warnings) = srx_kit::import_logseq_edn_whiteboard(&slug, &raw)?;
                let yaml_body = srx_kit::render_whiteboard_yaml(&doc)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug: slug.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let resp: WhiteboardPatchResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_PATCH,
                    &WhiteboardPatchReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let payload = serde_json::json!({
                    "patch": resp,
                    "warnings": warnings,
                });
                let human = format!(
                    "whiteboard import-edn: {} shapes={} warnings={}",
                    payload["patch"]["rel_path"].as_str().unwrap_or(""),
                    payload["patch"]["shape_count"].as_u64().unwrap_or(0),
                    warnings.len()
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        NotesAction::Pdf { action } => match action {
            PdfCliAction::List {
                stem,
                vault,
                state_dir,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: PdfAnnotationListResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_LIST,
                    &PdfAnnotationListReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "pdf {}: exists={} bytes={}",
                    resp.rel_path,
                    resp.exists,
                    resp.yaml_body.len()
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            PdfCliAction::Add {
                stem,
                page,
                kind,
                note,
                vault,
                state_dir,
                json,
            } => {
                let parsed_kind = srx_kit::PdfAnnotKind::parse(&kind)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: PdfAnnotationListResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_LIST,
                    &PdfAnnotationListReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let mut sidecar = if current.exists {
                    srx_kit::parse_pdf_annot_yaml(&current.yaml_body)?
                } else {
                    srx_kit::PdfAnnotationSidecar {
                        version: 1,
                        pdf_stem: stem.clone(),
                        annotations: Vec::new(),
                    }
                };
                let idx = sidecar.annotations.len() + 1;
                let color = match parsed_kind {
                    srx_kit::PdfAnnotKind::Highlight => "#f5c542",
                    srx_kit::PdfAnnotKind::StickyNote => "#4aa3ff",
                    srx_kit::PdfAnnotKind::InkStroke => "#ff6b6b",
                };
                sidecar.annotations.push(srx_kit::PdfAnnotation {
                    id: format!("a{idx}"),
                    page: page.max(1),
                    kind: parsed_kind,
                    x_bp: 1_000,
                    y_bp: u16::try_from(1_000 + ((idx - 1) % 8) * 900).unwrap_or(8_200),
                    w_bp: 3_000,
                    h_bp: 500,
                    color: color.to_owned(),
                    note_redacted: note,
                    quote_redacted: None,
                    block_uuid: None,
                });
                let yaml_body = srx_kit::render_pdf_annot_yaml(&sidecar)?;
                let resp: PdfAnnotationUpsertResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_UPSERT,
                    &PdfAnnotationUpsertReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "pdf {}: annotations={} conflict={} secret_blocked={}",
                    resp.rel_path, resp.annotation_count, resp.conflict, resp.secret_blocked
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(if resp.conflict || resp.secret_blocked {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
        },
        NotesAction::Neighbors {
            slug,
            depth,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphNeighborsResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_NEIGHBORS,
                &GraphNeighborsReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    center_slug: slug,
                    depth,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes neighbors: {} node(s), {} edge(s)",
                resp.nodes.len(),
                resp.edges.len()
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Srs { action } => {
            let now_epoch_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            match action {
                SrsCliAction::Due {
                    limit,
                    vault,
                    state_dir,
                    json,
                } => {
                    let root = resolve_vault_root(vault)?;
                    let dir = state_dir.unwrap_or_else(default_state_dir);
                    let resp: SrsDueListResp = rpc_call_structured(
                        &dir,
                        SocketPlane::Client,
                        CMD_SRS_DUE_LIST,
                        &SrsDueListReq {
                            vault_root: root.to_string_lossy().into_owned(),
                            now_epoch_s,
                            limit,
                            cursor: None,
                        },
                    )
                    .map_err(|e| e.to_string())?;
                    let human = format!(
                        "notes srs due: {} total, {} returned",
                        resp.due_total,
                        resp.cards.len()
                    );
                    emit_json_or_text(&resp, json || global_json, &human)?;
                    Ok(ExitCode::SUCCESS)
                }
                SrsCliAction::Review {
                    block_id,
                    rating,
                    vault,
                    state_dir,
                    json,
                } => {
                    let parsed_rating = match rating.to_ascii_lowercase().as_str() {
                        "again" => SrsRating::Again,
                        "hard" => SrsRating::Hard,
                        "good" => SrsRating::Good,
                        "easy" => SrsRating::Easy,
                        other => {
                            return Err(format!(
                                "invalid rating '{other}' (expected again|hard|good|easy)"
                            ));
                        }
                    };
                    let root = resolve_vault_root(vault)?;
                    let dir = state_dir.unwrap_or_else(default_state_dir);
                    let resp: SrsRecordReviewResp = rpc_call_structured(
                        &dir,
                        SocketPlane::Client,
                        CMD_SRS_RECORD_REVIEW,
                        &SrsRecordReviewReq {
                            vault_root: root.to_string_lossy().into_owned(),
                            block_id,
                            rating: parsed_rating,
                            now_epoch_s,
                        },
                    )
                    .map_err(|e| e.to_string())?;
                    let human = format!(
                        "notes srs review: block={} ease_bp={} interval_days={} reps={}",
                        resp.card.block_id,
                        resp.card.ease_bp,
                        resp.card.interval_days,
                        resp.card.repetitions
                    );
                    emit_json_or_text(&resp, json || global_json, &human)?;
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        NotesAction::Graph {
            max_nodes,
            max_edges,
            iterations,
            svg,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphForceLayoutResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_FORCE_LAYOUT,
                &GraphForceLayoutReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    max_nodes,
                    max_edges,
                    iterations,
                },
            )
            .map_err(|e| e.to_string())?;
            if svg && !(json || global_json) {
                println!("{}", srx_kit::render_force_graph_svg(&resp, 960, 640));
            } else {
                let human = format!(
                    "notes graph: {} node(s), {} edge(s), {} iter(s), truncated={}",
                    resp.nodes.len(),
                    resp.edges.len(),
                    resp.iterations_run,
                    resp.truncated
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Template { action } => match action {
            TemplateAction::List { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let (pages_dir, journals_dir, _) = read_cli_vault_dirs(&root);
                let mut rows = Vec::new();
                for dir_name in [pages_dir, journals_dir] {
                    let abs_dir = root.join(&dir_name);
                    let Ok(entries) = std::fs::read_dir(&abs_dir) else {
                        continue;
                    };
                    for entry in entries.flatten().take(128) {
                        let path = entry.path();
                        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        if !fname.ends_with(".md") && !fname.ends_with(".org") {
                            continue;
                        }
                        let rel = format!("{dir_name}/{fname}");
                        let Ok(bytes) = read_regular_capped(&path, MAX_OUTLINER_FILE_BYTES, &rel)
                        else {
                            continue;
                        };
                        let text = String::from_utf8_lossy(&bytes);
                        let is_org = fname.ends_with(".org");
                        for tpl in extract_cli_templates(&text, is_org) {
                            rows.push(serde_json::json!({
                                "name": tpl.name,
                                "rel_path": rel,
                                "include_parent": tpl.include_parent,
                                "lines": tpl.lines.len(),
                            }));
                        }
                    }
                }
                rows.sort_by(|a, b| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .cmp(&b["name"].as_str().unwrap_or("").to_ascii_lowercase())
                });
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "templates": rows,
                });
                let human = format!(
                    "templates: {}",
                    payload["templates"].as_array().map_or(0, Vec::len)
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            TemplateAction::Apply {
                name,
                path,
                block,
                vault,
                state_dir,
                json,
            } => {
                if !srx_policy::is_safe_vault_rel_path(&path) {
                    return Err(format!("unsafe vault relative path: {path}"));
                }
                let root = resolve_vault_root(vault)?;
                let target = root.join(&path);
                let current_bytes = read_regular_capped(&target, MAX_OUTLINER_FILE_BYTES, &path)?;
                let current = String::from_utf8(current_bytes.clone())
                    .map_err(|_| format!("{path} must be valid UTF-8"))?;
                let expected_blake3 = *blake3::hash(&current_bytes).as_bytes();
                let target_is_org = path.ends_with(".org");
                let needle = name.trim();
                let mut found = extract_cli_templates(&current, target_is_org)
                    .into_iter()
                    .find(|t| t.name.eq_ignore_ascii_case(needle));
                if found.is_none() {
                    let (pages_dir, journals_dir, _) = read_cli_vault_dirs(&root);
                    for dir_name in [pages_dir, journals_dir] {
                        let abs_dir = root.join(&dir_name);
                        let Ok(entries) = std::fs::read_dir(&abs_dir) else {
                            continue;
                        };
                        for entry in entries.flatten().take(128) {
                            let ep = entry.path();
                            let Some(fname) = ep.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            if !fname.ends_with(".md") && !fname.ends_with(".org") {
                                continue;
                            }
                            let rel = format!("{dir_name}/{fname}");
                            let Ok(bytes) = read_regular_capped(&ep, MAX_OUTLINER_FILE_BYTES, &rel)
                            else {
                                continue;
                            };
                            let text = String::from_utf8_lossy(&bytes);
                            if let Some(tpl) = extract_cli_templates(&text, fname.ends_with(".org"))
                                .into_iter()
                                .find(|t| t.name.eq_ignore_ascii_case(needle))
                            {
                                found = Some(tpl);
                                break;
                            }
                        }
                        if found.is_some() {
                            break;
                        }
                    }
                }
                let Some(tpl) = found else {
                    return Err(format!("template '{needle}' not found"));
                };
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let line_count = tpl.lines.len();
                let (start_byte, end_byte, replacement) =
                    insert_cli_template_after_block(&current, target_is_org, block, &tpl, secs)
                        .ok_or_else(|| "cannot insert template at requested block".to_owned())?;
                if matches!(
                    srx_policy::SecretMatcher::scan(
                        &srx_policy::LinearSecretMatcher::default(),
                        replacement.as_bytes()
                    ),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) {
                    return Err("template output blocked: secret detected".to_owned());
                }
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: OutlinerPatchFileResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_OUTLINER_PATCH_FILE,
                    &OutlinerPatchFileReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        rel_path: path.clone(),
                        expected_blake3,
                        edits: vec![OutlinerPatchOp {
                            start_byte,
                            end_byte,
                            replacement,
                        }],
                    },
                )
                .map_err(|e| e.to_string())?;
                let payload = serde_json::json!({
                    "template": tpl.name,
                    "rel_path": path,
                    "lines_inserted": line_count,
                    "bytes_written": resp.bytes_written,
                    "conflict": resp.conflict,
                    "diagnostic": resp.diagnostic,
                });
                let human = format!(
                    "template '{}' applied to {} ({line_count} lines, conflict={})",
                    tpl.name, path, resp.conflict
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(if resp.conflict || resp.diagnostic.is_some() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
        },
        NotesAction::Home {
            vault,
            state_dir: _,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let settings = read_cli_vault_settings(&root);
            let rel_path = if let Some(ref home) = settings.default_home {
                let slug = home.trim().to_ascii_lowercase().replace('/', "___");
                let primary_ext = if settings.is_org { "org" } else { "md" };
                let alt_ext = if settings.is_org { "md" } else { "org" };
                let c1 = format!("{}/{slug}.{primary_ext}", settings.pages_dir);
                let c2 = format!("{}/{slug}.{alt_ext}", settings.pages_dir);
                if std::fs::symlink_metadata(root.join(&c1))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    c1
                } else if std::fs::symlink_metadata(root.join(&c2))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    c2
                } else {
                    c1
                }
            } else {
                journal_rel_path_for_vault(Some(&root), None)?
            };
            let exists = std::fs::symlink_metadata(root.join(&rel_path))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
            let payload = serde_json::json!({
                "vault_root": root.to_string_lossy(),
                "default_home": settings.default_home,
                "rel_path": rel_path,
                "exists": exists,
            });
            let human = format!("home: {rel_path} (exists={exists})");
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Settings { action } => match action {
            NotesSettingsCliAction::Get { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let s = read_cli_vault_settings(&root);
                let fmt = if s.is_org { "org" } else { "markdown" };
                let wf = if s.preferred_workflow_later {
                    "now"
                } else {
                    "todo"
                };
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "preferred_format": fmt,
                    "preferred_workflow": wf,
                    "default_home": s.default_home,
                    "pages_directory": s.pages_dir,
                    "journals_directory": s.journals_dir,
                    "favorites": s.favorites,
                });
                let human = format!(
                    "settings: format={fmt} workflow={wf} home={} pages={} journals={} favorites={}",
                    s.default_home.as_deref().unwrap_or("none"),
                    s.pages_dir,
                    s.journals_dir,
                    s.favorites.len()
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            NotesSettingsCliAction::Set {
                format,
                workflow,
                home,
                clear_home,
                pages_dir,
                journals_dir,
                vault,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let home_opt = if clear_home {
                    Some(None)
                } else {
                    home.as_deref().map(Some)
                };
                let s = update_cli_vault_settings(
                    &root,
                    format.as_deref(),
                    workflow.as_deref(),
                    home_opt,
                    pages_dir.as_deref(),
                    journals_dir.as_deref(),
                )?;
                let fmt = if s.is_org { "org" } else { "markdown" };
                let wf = if s.preferred_workflow_later {
                    "now"
                } else {
                    "todo"
                };
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "preferred_format": fmt,
                    "preferred_workflow": wf,
                    "default_home": s.default_home,
                    "pages_directory": s.pages_dir,
                    "journals_directory": s.journals_dir,
                    "favorites": s.favorites,
                });
                let human = format!(
                    "settings updated: format={fmt} workflow={wf} home={} pages={} journals={} favorites={}",
                    s.default_home.as_deref().unwrap_or("none"),
                    s.pages_dir,
                    s.journals_dir,
                    s.favorites.len()
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        NotesAction::Assets { vault, json } => {
            let root = resolve_vault_root(vault)?;
            let assets = list_cli_vault_assets(&root)?;
            let items: Vec<serde_json::Value> = assets
                .iter()
                .map(|(name, bytes)| serde_json::json!({ "name": name, "bytes": bytes }))
                .collect();
            let payload = serde_json::json!({
                "vault_root": root.to_string_lossy(),
                "assets": items,
            });
            let human = if assets.is_empty() {
                "assets: (none)".to_owned()
            } else {
                let parts: Vec<String> = assets
                    .iter()
                    .map(|(n, sz)| format!("{n} ({sz} B)"))
                    .collect();
                format!("assets: {}", parts.join(", "))
            };
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Macros { action } => match action {
            NotesMacrosCliAction::List { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let macros = read_cli_vault_macros(&root);
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "macros": macros,
                });
                let human = if macros.is_empty() {
                    "macros: (none)".to_owned()
                } else {
                    let parts: Vec<String> =
                        macros.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    format!("macros: {}", parts.join(", "))
                };
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            NotesMacrosCliAction::Set {
                name,
                template,
                clear,
                vault,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let tpl_opt = if clear { None } else { template.as_deref() };
                if !clear && tpl_opt.is_none_or(|t| t.trim().is_empty()) {
                    return Err("provide a macro template or pass --clear".to_owned());
                }
                let macros = upsert_cli_vault_macro(&root, &name, tpl_opt)?;
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "macros": macros,
                });
                let human = format!(
                    "macros updated: {} (total={})",
                    name.trim().to_ascii_lowercase(),
                    macros.len()
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        NotesAction::Favorites { action } => match action {
            FavoritesCliAction::List { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let settings = read_cli_vault_settings(&root);
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "favorites": settings.favorites,
                });
                let human = if settings.favorites.is_empty() {
                    "favorites: (none)".to_owned()
                } else {
                    format!("favorites: {}", settings.favorites.join(", "))
                };
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            FavoritesCliAction::Toggle { slug, vault, json } => {
                let root = resolve_vault_root(vault)?;
                let (added, favorites) = toggle_cli_vault_favorite(&root, &slug)?;
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "slug": slug.trim(),
                    "added": added,
                    "favorites": favorites,
                });
                let verb = if added { "added" } else { "removed" };
                let human = format!("favorite {verb}: {}", slug.trim());
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn build_cli_delete_page_req(
    vault_root: &Path,
    rel_path: &str,
    confirm: &str,
) -> Result<OutlinerDeletePageReq, String> {
    if !srx_policy::is_safe_vault_rel_path(rel_path) {
        return Err("unsafe vault relative path".to_owned());
    }
    let settings = read_cli_vault_settings(vault_root);
    let j_prefix = format!(
        "{}/",
        settings
            .journals_dir
            .trim_end_matches('/')
            .to_ascii_lowercase()
    );
    if rel_path.to_ascii_lowercase().starts_with(&j_prefix) {
        return Err("journal pages cannot be deleted".to_owned());
    }
    if !rel_path.ends_with(".md") && !rel_path.ends_with(".org") {
        return Err("delete target must end in .md or .org".to_owned());
    }
    let trimmed = sanitize_cli_page_name(confirm)
        .ok_or_else(|| "confirm title must be 1..=128 safe characters".to_owned())?;
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("confirm title must not contain newlines".to_owned());
    }
    let full = vault_root.join(rel_path);
    let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, rel_path)?;
    let _text =
        String::from_utf8(bytes.clone()).map_err(|_| format!("{rel_path} must be valid UTF-8"))?;
    let expected_blake3 = *blake3::hash(&bytes).as_bytes();
    Ok(OutlinerDeletePageReq {
        vault_root: vault_root.to_string_lossy().into_owned(),
        rel_path: rel_path.to_owned(),
        expected_blake3,
        confirm_title: trimmed,
    })
}

fn build_cli_rename_page_req(
    vault_root: &Path,
    old_rel_path: &str,
    new_title: &str,
) -> Result<OutlinerRenamePageReq, String> {
    if !srx_policy::is_safe_vault_rel_path(old_rel_path) {
        return Err("unsafe vault relative path".to_owned());
    }
    if old_rel_path.starts_with("journals/") {
        return Err("journal pages cannot be renamed".to_owned());
    }
    let is_org = old_rel_path.ends_with(".org");
    if !is_org && !old_rel_path.ends_with(".md") {
        return Err("rename source must end in .md or .org".to_owned());
    }
    let trimmed = sanitize_cli_page_name(new_title)
        .ok_or_else(|| "new page title must be 1..=128 safe characters".to_owned())?;
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("new page title must not contain newlines".to_owned());
    }
    if matches!(
        srx_policy::SecretMatcher::scan(
            &srx_policy::LinearSecretMatcher::default(),
            trimmed.as_bytes(),
        ),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err("secret detected in new page title; rename blocked".to_owned());
    }
    let full = vault_root.join(old_rel_path);
    let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, old_rel_path)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{old_rel_path} must be valid UTF-8"))?;
    let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
    let old_fname = old_rel_path.rsplit('/').next().unwrap_or(old_rel_path);
    let fallback_title = old_fname
        .strip_suffix(".md")
        .or_else(|| old_fname.strip_suffix(".org"))
        .unwrap_or(old_fname)
        .replace("___", "/");
    let old_title = text
        .lines()
        .take(5)
        .find_map(|line| {
            let t = line.trim_start();
            if !is_org
                && t.get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("title::"))
            {
                let v = t[7..].trim();
                (!v.is_empty()).then(|| v.to_owned())
            } else if is_org
                && t.get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("#+TITLE:"))
            {
                let v = t[8..].trim();
                (!v.is_empty()).then(|| v.to_owned())
            } else {
                None
            }
        })
        .unwrap_or(fallback_title);
    let settings = read_cli_vault_settings(vault_root);
    let ext = if is_org { "org" } else { "md" };
    let slug = trimmed.to_ascii_lowercase().replace('/', "___");
    let new_rel_path = format!("{}/{slug}.{ext}", settings.pages_dir.trim_end_matches('/'));
    if !srx_policy::is_safe_vault_rel_path(&new_rel_path) || new_rel_path.starts_with("journals/") {
        return Err("unsafe destination page path".to_owned());
    }
    Ok(OutlinerRenamePageReq {
        vault_root: vault_root.to_string_lossy().into_owned(),
        old_rel_path: old_rel_path.to_owned(),
        new_rel_path,
        old_title,
        new_title: trimmed,
        expected_blake3,
    })
}

fn cli_block_span(text: &str, is_org: bool, block_idx: usize) -> Option<(usize, usize, usize)> {
    let mut blocks: Vec<(usize, usize, usize)> = Vec::new();
    let mut off = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let trimmed = raw_line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((depth, _)) = parse_cli_block_line(trimmed, is_org) {
            if let Some(last) = blocks.last_mut() {
                last.1 = off;
            }
            blocks.push((off, text.len(), depth));
        }
        off += raw_line.len();
    }
    blocks.get(block_idx).copied()
}

fn cli_validate_ymd_dow(ymd: &str) -> Result<(i64, u32, u32, &'static str), String> {
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut parts = ymd.split('-');
    let (Some(ys), Some(ms), Some(ds), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("date must be YYYY-MM-DD".to_owned());
    };
    if ys.len() != 4 || ms.len() != 2 || ds.len() != 2 {
        return Err("date must be YYYY-MM-DD".to_owned());
    }
    let year: i64 = ys.parse().map_err(|_| "invalid year".to_owned())?;
    let month: u32 = ms.parse().map_err(|_| "invalid month".to_owned())?;
    let day: u32 = ds.parse().map_err(|_| "invalid day".to_owned())?;
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err("date out of range".to_owned());
    }
    let m = i64::from(month);
    let y_adj = year - i64::from(m <= 2);
    let era = if y_adj >= 0 {
        y_adj
    } else {
        y_adj.saturating_sub(399)
    } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let (ry, rm, rd) = unix_secs_to_utc_ymd((days.max(0) as u64).saturating_mul(86_400));
    if (ry, rm, rd) != (year, month, day) {
        return Err("invalid calendar date".to_owned());
    }
    let dow = WEEKDAYS
        .get((days.saturating_add(3).rem_euclid(7)) as usize)
        .copied()
        .unwrap_or("Thu");
    Ok((year, month, day, dow))
}

fn compute_cli_plan_op(
    text: &str,
    is_org: bool,
    block_idx: usize,
    is_deadline: bool,
    date_ymd: Option<&str>,
    repeater: Option<&str>,
) -> Result<OutlinerPatchOp, String> {
    let (start, end, depth) = cli_block_span(text, is_org, block_idx)
        .ok_or_else(|| format!("block index {block_idx} not found"))?;
    let slice = text
        .get(start..end)
        .ok_or_else(|| "invalid block range".to_owned())?;
    let kw = if is_deadline {
        "DEADLINE:"
    } else {
        "SCHEDULED:"
    };
    let new_token = match date_ymd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let (y, m, d, dow) = cli_validate_ymd_dow(raw)?;
            let rep_opt = repeater.map(str::trim).filter(|s| !s.is_empty());
            if let Some(r) = rep_opt {
                let body = r
                    .strip_prefix("++")
                    .or_else(|| r.strip_prefix(".+"))
                    .or_else(|| r.strip_prefix('+'))
                    .ok_or_else(|| "invalid repeater prefix".to_owned())?;
                if body.len() < 2 || body.len() > 4 {
                    return Err("invalid repeater".to_owned());
                }
                let (n_s, u_s) = body.split_at(body.len() - 1);
                if !matches!(u_s, "h" | "d" | "w" | "m" | "y")
                    || n_s.parse::<u32>().map_or(true, |v| v == 0)
                {
                    return Err("invalid repeater".to_owned());
                }
                Some(format!("{kw} <{y:04}-{m:02}-{d:02} {dow} {r}>"))
            } else {
                Some(format!("{kw} <{y:04}-{m:02}-{d:02} {dow}>"))
            }
        }
        None => None,
    };
    let kw_lower = kw.to_ascii_lowercase();
    let mut off = 0usize;
    for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
        let line_end = off + raw_line.len();
        let lower = raw_line.to_ascii_lowercase();
        if let Some(rel_kw) = lower.find(&kw_lower) {
            let after_kw = &raw_line[rel_kw + kw.len()..];
            let ws_len = after_kw.len() - after_kw.trim_start_matches(' ').len();
            let after_ws = &after_kw[ws_len..];
            if after_ws.starts_with('<')
                && let Some(close_rel) = after_ws.find('>')
            {
                let tok_start = off + rel_kw;
                let tok_end = off + rel_kw + kw.len() + ws_len + close_rel + 1;
                if let Some(tok) = new_token {
                    return Ok(OutlinerPatchOp {
                        start_byte: (start + tok_start) as u64,
                        end_byte: (start + tok_end) as u64,
                        replacement: tok,
                    });
                }
                if line_idx > 0
                    && raw_line[..rel_kw].trim().is_empty()
                    && raw_line[rel_kw + kw.len() + ws_len + close_rel + 1..]
                        .trim()
                        .is_empty()
                {
                    return Ok(OutlinerPatchOp {
                        start_byte: (start + off) as u64,
                        end_byte: (start + line_end) as u64,
                        replacement: String::new(),
                    });
                }
                return Ok(OutlinerPatchOp {
                    start_byte: (start + tok_start) as u64,
                    end_byte: (start + tok_end) as u64,
                    replacement: String::new(),
                });
            }
        }
        off = line_end;
    }
    let tok = new_token.ok_or_else(|| "planning timestamp not present to clear".to_owned())?;
    let indent = if is_org {
        String::new()
    } else {
        "  ".repeat(depth + 1)
    };
    let prefix = if end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n') {
        "\n"
    } else {
        ""
    };
    Ok(OutlinerPatchOp {
        start_byte: end as u64,
        end_byte: end as u64,
        replacement: format!("{prefix}{indent}{tok}\n"),
    })
}

fn compute_cli_page_property_op(
    text: &str,
    is_org: bool,
    key: &str,
    value: Option<&str>,
) -> Result<OutlinerPatchOp, String> {
    if key.chars().any(srx_proto::is_invisible_or_control)
        || value.is_some_and(|v| v.chars().any(srx_proto::is_invisible_or_control))
    {
        return Err(
            "property key or value contains forbidden control or invisible characters".to_owned(),
        );
    }
    let key_t = key.trim();
    let kbytes = key_t.as_bytes();
    if kbytes.is_empty()
        || kbytes.len() > 64
        || !kbytes[0].is_ascii_alphabetic()
        || !kbytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err("invalid property key".to_owned());
    }
    let val_opt = value.map(str::trim).filter(|v| !v.is_empty());
    let matcher = srx_policy::LinearSecretMatcher::default();
    if matches!(
        srx_policy::SecretMatcher::scan(&matcher, key_t.as_bytes()),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err("secret detected in property key".to_owned());
    }
    if let Some(val) = val_opt {
        if val.len() > 512 || val.contains('\n') || val.contains('\r') {
            return Err("invalid property value".to_owned());
        }
        if matches!(
            srx_policy::SecretMatcher::scan(&matcher, val.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected in property value".to_owned());
        }
    }
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let key_lower = key_t.to_ascii_lowercase();
    if !is_org {
        let mut off = 0usize;
        let mut insert_offset = 0usize;
        for raw_line in text.split_inclusive('\n') {
            let line_start = off;
            let line_end = off + raw_line.len();
            let (body, line_nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                (s, "\r\n")
            } else if let Some(s) = raw_line.strip_suffix('\n') {
                (s, "\n")
            } else {
                (raw_line, "")
            };
            let trimmed = body.trim();
            let after_indent = body.trim_start();
            if after_indent.starts_with("- ")
                || after_indent.starts_with("* ")
                || after_indent == "-"
                || after_indent == "*"
                || trimmed.starts_with("```")
                || trimmed.starts_with("~~~")
            {
                break;
            }
            if let Some((rk, _)) = trimmed.split_once("::") {
                let k = rk.trim().to_ascii_lowercase();
                if k == key_lower {
                    if let Some(val) = val_opt {
                        let out_nl = if line_nl.is_empty() && line_end < text.len() {
                            nl
                        } else {
                            line_nl
                        };
                        return Ok(OutlinerPatchOp {
                            start_byte: line_start as u64,
                            end_byte: line_end as u64,
                            replacement: format!("{key_lower}:: {val}{out_nl}"),
                        });
                    }
                    return Ok(OutlinerPatchOp {
                        start_byte: line_start as u64,
                        end_byte: line_end as u64,
                        replacement: String::new(),
                    });
                }
                insert_offset = line_end;
            }
            off = line_end;
        }
        let val = val_opt.ok_or_else(|| "page property not present to delete".to_owned())?;
        let prefix = if insert_offset > 0 && text.as_bytes().get(insert_offset - 1) != Some(&b'\n')
        {
            nl
        } else {
            ""
        };
        return Ok(OutlinerPatchOp {
            start_byte: insert_offset as u64,
            end_byte: insert_offset as u64,
            replacement: format!("{prefix}{key_lower}:: {val}{nl}"),
        });
    }
    let (directive, formatted_val) = match (key_lower.as_str(), val_opt) {
        ("title", Some(val)) => ("#+TITLE:".to_owned(), Some(val.to_owned())),
        ("alias" | "aliases", Some(val)) => ("#+ALIAS:".to_owned(), Some(val.to_owned())),
        ("tags" | "filetags", Some(val)) => {
            let tokens: Vec<&str> = val
                .split([',', ':', ' ', '\t'])
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err("empty tags value".to_owned());
            }
            (
                "#+FILETAGS:".to_owned(),
                Some(format!(":{}:", tokens.join(":"))),
            )
        }
        (_, Some(val)) => (
            format!("#+{}:", key_t.to_ascii_uppercase()),
            Some(val.to_owned()),
        ),
        (_, None) => (String::new(), None),
    };
    let matches_key = |kw: &str| {
        let kw_l = kw.to_ascii_lowercase();
        if matches!(key_lower.as_str(), "tags" | "filetags") {
            matches!(kw_l.as_str(), "tags" | "filetags")
        } else if matches!(key_lower.as_str(), "alias" | "aliases") {
            matches!(kw_l.as_str(), "alias" | "aliases")
        } else {
            kw_l == key_lower
        }
    };
    let mut off = 0usize;
    let mut insert_offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_start = off;
        let line_end = off + raw_line.len();
        let (body, line_nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = raw_line.strip_suffix('\n') {
            (s, "\n")
        } else {
            (raw_line, "")
        };
        let stars = body.bytes().take_while(|&b| b == b'*').count();
        if (1..=16).contains(&stars) && body.as_bytes().get(stars) == Some(&b' ') {
            break;
        }
        let trimmed = body.trim();
        if trimmed.to_ascii_uppercase().starts_with("#+BEGIN_") {
            break;
        }
        if let Some(after_hash) = trimmed.strip_prefix("#+")
            && let Some((raw_kw, _)) = after_hash.split_once(':')
        {
            if matches_key(raw_kw.trim()) {
                if let Some(val) = formatted_val {
                    let out_nl = if line_nl.is_empty() && line_end < text.len() {
                        nl
                    } else {
                        line_nl
                    };
                    return Ok(OutlinerPatchOp {
                        start_byte: line_start as u64,
                        end_byte: line_end as u64,
                        replacement: format!("{directive} {val}{out_nl}"),
                    });
                }
                return Ok(OutlinerPatchOp {
                    start_byte: line_start as u64,
                    end_byte: line_end as u64,
                    replacement: String::new(),
                });
            }
            insert_offset = line_end;
        }
        off = line_end;
    }
    let val = formatted_val.ok_or_else(|| "page property not present to delete".to_owned())?;
    let prefix = if insert_offset > 0 && text.as_bytes().get(insert_offset - 1) != Some(&b'\n') {
        nl
    } else {
        ""
    };
    Ok(OutlinerPatchOp {
        start_byte: insert_offset as u64,
        end_byte: insert_offset as u64,
        replacement: format!("{prefix}{directive} {val}{nl}"),
    })
}

fn compute_cli_property_op(
    text: &str,
    is_org: bool,
    block_idx: usize,
    key: &str,
    value: Option<&str>,
) -> Result<OutlinerPatchOp, String> {
    let key_t = key.trim();
    let kbytes = key_t.as_bytes();
    if kbytes.is_empty()
        || kbytes.len() > 64
        || !kbytes[0].is_ascii_alphabetic()
        || !kbytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err("invalid property key".to_owned());
    }
    let val_opt = value.map(str::trim).filter(|v| !v.is_empty());
    if let Some(val) = val_opt {
        if val.len() > 512 || val.contains('\n') || val.contains('\r') {
            return Err("invalid property value".to_owned());
        }
        if matches!(
            srx_policy::SecretMatcher::scan(
                &srx_policy::LinearSecretMatcher::default(),
                val.as_bytes(),
            ),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected in property value".to_owned());
        }
    }
    let (start, end, depth) = cli_block_span(text, is_org, block_idx)
        .ok_or_else(|| format!("block index {block_idx} not found"))?;
    let slice = text
        .get(start..end)
        .ok_or_else(|| "invalid block range".to_owned())?;
    if !is_org {
        let needle = format!("{}::", key_t.to_ascii_lowercase());
        let mut off = 0usize;
        for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
            let line_end = off + raw_line.len();
            if line_idx > 0 && raw_line.trim().to_ascii_lowercase().starts_with(&needle) {
                let ws_len = raw_line.len() - raw_line.trim_start().len();
                let ws = &raw_line[..ws_len];
                let repl = val_opt.map_or_else(String::new, |v| format!("{ws}{key_t}:: {v}\n"));
                return Ok(OutlinerPatchOp {
                    start_byte: (start + off) as u64,
                    end_byte: (start + line_end) as u64,
                    replacement: repl,
                });
            }
            off = line_end;
        }
        let val = val_opt.ok_or_else(|| "property not found to delete".to_owned())?;
        let indent = "  ".repeat(depth + 1);
        let prefix = if end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n') {
            "\n"
        } else {
            ""
        };
        Ok(OutlinerPatchOp {
            start_byte: end as u64,
            end_byte: end as u64,
            replacement: format!("{prefix}{indent}{key_t}:: {val}\n"),
        })
    } else {
        let needle = format!(":{}:", key_t.to_ascii_lowercase());
        let mut off = 0usize;
        let mut in_props = false;
        let mut end_drawer_off: Option<(usize, String)> = None;
        for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
            let line_end = off + raw_line.len();
            if line_idx > 0 {
                let trimmed = raw_line.trim();
                if !in_props && trimmed.eq_ignore_ascii_case(":PROPERTIES:") {
                    in_props = true;
                } else if in_props && trimmed.eq_ignore_ascii_case(":END:") {
                    let ws_len = raw_line.len() - raw_line.trim_start().len();
                    end_drawer_off = Some((off, raw_line[..ws_len].to_owned()));
                    break;
                } else if in_props && trimmed.to_ascii_lowercase().starts_with(&needle) {
                    let ws_len = raw_line.len() - raw_line.trim_start().len();
                    let ws = &raw_line[..ws_len];
                    let repl = val_opt.map_or_else(String::new, |v| format!("{ws}:{key_t}: {v}\n"));
                    return Ok(OutlinerPatchOp {
                        start_byte: (start + off) as u64,
                        end_byte: (start + line_end) as u64,
                        replacement: repl,
                    });
                }
            }
            off = line_end;
        }
        let val = val_opt.ok_or_else(|| "property not found to delete".to_owned())?;
        if let Some((drawer_end, ws)) = end_drawer_off {
            let pos = start + drawer_end;
            return Ok(OutlinerPatchOp {
                start_byte: pos as u64,
                end_byte: pos as u64,
                replacement: format!("{ws}:{key_t}: {val}\n"),
            });
        }
        let prefix = if end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n') {
            "\n"
        } else {
            ""
        };
        Ok(OutlinerPatchOp {
            start_byte: end as u64,
            end_byte: end as u64,
            replacement: format!("{prefix}:PROPERTIES:\n:{key_t}: {val}\n:END:\n"),
        })
    }
}

/// Returns the byte offset where a command-line task block ends.
///
/// The block holds its own lines: the bullet line and the lines below it, up to
/// the next bullet or headline of any level. Child bullets and later siblings stay
/// out. A bullet marker inside a fenced code block does not end the block.
fn cli_task_region_end(text: &str, line_start: usize) -> usize {
    let mut off = line_start;
    let mut in_fence = false;
    let mut first = true;
    for seg in text[line_start..].split_inclusive('\n') {
        if first {
            first = false;
            off += seg.len();
            continue;
        }
        let no_nl = seg
            .strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg);
        let indent_len = no_nl
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let after = &no_nl[indent_len..];
        let is_fence = after.starts_with("\u{60}\u{60}\u{60}") || after.starts_with("~~~");
        if !in_fence {
            let is_bullet = after.starts_with("- ") || {
                let stars = after.bytes().take_while(|&b| b == b'*').count();
                stars > 0 && after.as_bytes().get(stars) == Some(&b' ')
            };
            if is_bullet {
                return off;
            }
        }
        if is_fence {
            in_fence = !in_fence;
        }
        off += seg.len();
    }
    text.len()
}

/// Builds the `toggle-task` op for the step to `DONE` on a repeating task.
///
/// Advances the repeater on the task's own `SCHEDULED:` or `DEADLINE:` line with
/// the shared `srx-editor` rule, then resets the marker to `TODO` (or `LATER`).
/// Returns `None` when the task holds no valid repeater, so the caller keeps the
/// plain `DONE` edit.
fn cli_repeater_done_op(
    text: &str,
    line_start: usize,
    body_start: usize,
    kw_len: usize,
    later_now: bool,
) -> Option<OutlinerPatchOp> {
    let region_end = cli_task_region_end(text, line_start);
    let region = text.get(line_start..region_end)?;
    let mut advanced = String::with_capacity(region.len());
    let mut changed = false;
    let mut in_fence = false;
    for line in region.split_inclusive('\n') {
        let head = line.trim_start();
        if head.starts_with("\u{60}\u{60}\u{60}") || head.starts_with("~~~") {
            in_fence = !in_fence;
        }
        // The planning text can follow the task title or have its own line.
        let planning = ["SCHEDULED:", "DEADLINE:"]
            .iter()
            .filter_map(|label| line.find(label))
            .min()
            .filter(|&at| !in_fence && (advanced.is_empty() || line[..at].trim().is_empty()));
        let next = planning.and_then(|at| {
            srx_editor::outliner::advance_repeater_timestamps(&line[at..])
                .map(|tail| format!("{}{tail}", &line[..at]))
        });
        changed |= next.is_some();
        advanced.push_str(next.as_deref().unwrap_or(line));
    }
    if !changed {
        return None;
    }
    let rel = body_start.checked_sub(line_start)?;
    let reset = if later_now { "LATER" } else { "TODO" };
    if rel + kw_len > advanced.len()
        || !advanced.is_char_boundary(rel)
        || !advanced.is_char_boundary(rel + kw_len)
    {
        return None;
    }
    advanced.replace_range(rel..rel + kw_len, reset);
    Some(OutlinerPatchOp {
        start_byte: line_start as u64,
        end_byte: region_end as u64,
        replacement: advanced,
    })
}

/// Reports whether a hash-guarded outliner patch write was refused by the daemon.
///
/// A conflict (stale `expected_blake3`) or any diagnostic (for example a paused
/// `secret_detected` save) means zero bytes reached disk. The command must then
/// report failure, so a user or a script never treats a blocked save as done.
fn outliner_patch_write_blocked(resp: &OutlinerPatchFileResp) -> bool {
    resp.conflict || resp.diagnostic.is_some()
}

/// Builds the `toggle-task` patch by the bullet-index rule of the command line.
///
/// Counts bullets and headlines exactly as the earlier command did, and steps the
/// task keyword the same way. One case differs: when the task reaches `DONE` and
/// holds a valid repeater on its own `SCHEDULED:` or `DEADLINE:` line, the date
/// advances and the marker resets, through the shared `srx-editor` rule.
fn compute_cli_toggle_task_op(
    text: &str,
    block_idx: usize,
    later_now: bool,
) -> Option<OutlinerPatchOp> {
    let mut offset = 0usize;
    let mut cur_bullet = 0usize;
    for seg in text.split_inclusive('\n') {
        let no_nl = seg
            .strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg);
        let indent_len = no_nl
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let after = &no_nl[indent_len..];
        let marker_len = if after.starts_with("- ") {
            Some(2usize)
        } else {
            let stars = after.bytes().take_while(|&b| b == b'*').count();
            (stars > 0 && after.as_bytes().get(stars) == Some(&b' ')).then_some(stars + 1)
        };
        if let Some(mlen) = marker_len {
            if cur_bullet == block_idx {
                let body_start = offset + indent_len + mlen;
                let rest = &after[mlen..];
                let candidates = [
                    "CANCELLED",
                    "CANCELED",
                    "WAITING",
                    "DOING",
                    "LATER",
                    "TODO",
                    "DONE",
                    "NOW",
                ];
                for kw in candidates {
                    if let Some(tail) = rest.strip_prefix(kw)
                        && (tail.is_empty() || tail.starts_with(' ') || tail.starts_with('\t'))
                    {
                        let next = match (kw, later_now) {
                            ("LATER", _) => "NOW",
                            ("NOW", _) | ("DOING", _) => "DONE",
                            ("DONE", true) | ("CANCELLED" | "CANCELED", true) => "LATER",
                            ("DONE", false) | ("CANCELLED" | "CANCELED", false) => "TODO",
                            ("TODO", _) | ("WAITING", _) => "DOING",
                            _ => "TODO",
                        };
                        if next == "DONE"
                            && let Some(op) =
                                cli_repeater_done_op(text, offset, body_start, kw.len(), later_now)
                        {
                            return Some(op);
                        }
                        return Some(OutlinerPatchOp {
                            start_byte: body_start as u64,
                            end_byte: (body_start + kw.len()) as u64,
                            replacement: next.to_owned(),
                        });
                    }
                }
                let prefix = if later_now { "LATER " } else { "TODO " };
                return Some(OutlinerPatchOp {
                    start_byte: body_start as u64,
                    end_byte: body_start as u64,
                    replacement: prefix.to_owned(),
                });
            }
            cur_bullet += 1;
        }
        offset += seg.len();
    }
    None
}

fn export_cli_clean_note(
    text: &str,
    is_org: bool,
    zoom_block: Option<usize>,
    plain_text: bool,
) -> Result<String, String> {
    if matches!(
        srx_policy::SecretMatcher::scan(
            &srx_policy::LinearSecretMatcher::default(),
            text.as_bytes()
        ),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err("secret detected in note; export blocked".to_owned());
    }
    let is_internal_key = |k: &str| {
        matches!(
            k,
            "id" | "collapsed"
                | "template"
                | "template-including-parent"
                | "logseq.order-list-type"
                | "heading"
                | "card-last-interval"
                | "card-repeats"
                | "card-ease-factor"
                | "card-next-schedule"
                | "card-last-reviewed"
                | "card-last-score"
        )
    };
    struct RawBlock {
        depth: usize,
        lines: Vec<String>,
    }
    let mut blocks: Vec<RawBlock> = Vec::new();
    let mut in_drawer = false;
    let mut in_code = false;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if !in_code {
            if upper == ":LOGBOOK:" || upper == ":PROPERTIES:" {
                in_drawer = true;
                continue;
            }
            if in_drawer {
                if upper == ":END:" {
                    in_drawer = false;
                }
                continue;
            }
            if let Some((k, _)) = trimmed.split_once("::")
                && is_internal_key(&k.trim().to_ascii_lowercase())
            {
                continue;
            }
        }
        if is_org && upper.starts_with("#+BEGIN_SRC") {
            in_code = true;
            if !plain_text && let Some(last) = blocks.last_mut() {
                let lang = trimmed["#+BEGIN_SRC".len()..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                last.lines.push(format!("```{lang}"));
            }
            continue;
        }
        if is_org && upper.starts_with("#+END_SRC") {
            in_code = false;
            if !plain_text && let Some(last) = blocks.last_mut() {
                last.lines.push("```".to_owned());
            }
            continue;
        }
        if !in_code {
            if is_org {
                let stars = line.bytes().take_while(|&b| b == b'*').count();
                if stars > 0 && line.as_bytes().get(stars) == Some(&b' ') {
                    blocks.push(RawBlock {
                        depth: stars - 1,
                        lines: vec![line[stars + 1..].to_owned()],
                    });
                    continue;
                }
            } else {
                let indent = line
                    .bytes()
                    .take_while(|&b| b == b' ' || b == b'\t')
                    .count();
                let rest = &line[indent..];
                if let Some(body) = rest.strip_prefix("- ") {
                    blocks.push(RawBlock {
                        depth: indent / 2,
                        lines: vec![body.to_owned()],
                    });
                    continue;
                }
            }
        }
        if !trimmed.is_empty()
            && let Some(last) = blocks.last_mut()
        {
            last.lines.push(trimmed.to_owned());
        }
    }
    let (start_idx, end_idx, base_depth) = if let Some(z) = zoom_block {
        let Some(root) = blocks.get(z) else {
            return Err(format!("block index {z} out of range"));
        };
        let mut end = z + 1;
        while let Some(later) = blocks.get(end) {
            if later.depth > root.depth {
                end += 1;
            } else {
                break;
            }
        }
        (z, end, root.depth)
    } else {
        (0, blocks.len(), 0)
    };
    let mut out = String::new();
    for block in &blocks[start_idx..end_idx] {
        let rel_depth = block.depth.saturating_sub(base_depth);
        let lead = "  ".repeat(rel_depth);
        let cont = "  ".repeat(rel_depth + 1);
        for (idx, line) in block.lines.iter().enumerate() {
            let rendered = if plain_text {
                line.replace("**", "")
                    .replace("__", "")
                    .replace("==", "")
                    .replace("~~", "")
                    .replace("[[", "")
                    .replace("]]", "")
            } else {
                line.clone()
            };
            if idx == 0 {
                out.push_str(&lead);
                out.push_str("- ");
            } else {
                out.push_str(&cont);
            }
            out.push_str(&rendered);
            out.push('\n');
        }
    }
    Ok(out)
}

fn compute_cli_insert_block_op(
    text: &str,
    is_org: bool,
    block_idx: usize,
    as_child: bool,
    body: &str,
) -> Result<OutlinerPatchOp, String> {
    let trimmed = body.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid block text".to_owned());
    }
    if matches!(
        srx_policy::SecretMatcher::scan(
            &srx_policy::LinearSecretMatcher::default(),
            trimmed.as_bytes()
        ),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err("secret detected in block text; blocked".to_owned());
    }
    struct BlockHead {
        start: usize,
        end: usize,
        depth: usize,
        indent_len: usize,
    }
    let mut blocks: Vec<BlockHead> = Vec::new();
    let mut offset = 0usize;
    for chunk in text.split_inclusive('\n') {
        let line = chunk.trim_end_matches('\n').trim_end_matches('\r');
        if is_org {
            let stars = line.bytes().take_while(|&b| b == b'*').count();
            if stars > 0 && line.as_bytes().get(stars) == Some(&b' ') {
                blocks.push(BlockHead {
                    start: offset,
                    end: offset + chunk.len(),
                    depth: stars - 1,
                    indent_len: 0,
                });
            } else if let Some(last) = blocks.last_mut() {
                last.end = offset + chunk.len();
            }
        } else {
            let indent = line
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            let rest = &line[indent..];
            if rest.starts_with("- ") || rest == "-" {
                blocks.push(BlockHead {
                    start: offset,
                    end: offset + chunk.len(),
                    depth: indent,
                    indent_len: indent,
                });
            } else if let Some(last) = blocks.last_mut() {
                last.end = offset + chunk.len();
            }
        }
        offset += chunk.len();
    }
    let Some(root) = blocks.get(block_idx) else {
        return Err(format!("block index {block_idx} out of range"));
    };
    let mut sub_end = root.end;
    for later in &blocks[block_idx + 1..] {
        if later.depth > root.depth {
            sub_end = later.end;
        } else {
            break;
        }
    }
    let needs_nl = sub_end > 0 && text.as_bytes().get(sub_end - 1) != Some(&b'\n');
    let mut replacement = String::new();
    if needs_nl {
        replacement.push('\n');
    }
    if is_org {
        let stars = (root.depth + if as_child { 2 } else { 1 }).clamp(1, 16);
        for _ in 0..stars {
            replacement.push('*');
        }
        replacement.push(' ');
    } else {
        let indent = text
            .get(root.start..root.start + root.indent_len)
            .unwrap_or("");
        replacement.push_str(indent);
        if as_child {
            replacement.push_str("  - ");
        } else {
            replacement.push_str("- ");
        }
    }
    replacement.push_str(trimmed);
    replacement.push('\n');
    Ok(OutlinerPatchOp {
        start_byte: sub_end as u64,
        end_byte: sub_end as u64,
        replacement,
    })
}

fn list_cli_vault_assets(vault_root: &Path) -> Result<Vec<(String, u64)>, String> {
    const MAX_ASSET_BYTES: usize = 10 * 1024 * 1024;
    let assets_dir = vault_root.join("assets");
    match std::fs::symlink_metadata(&assets_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("refusing symlink or non-directory assets path".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("stat assets directory failed: {e}")),
    }
    let rd = std::fs::read_dir(&assets_dir).map_err(|e| format!("read assets dir failed: {e}"))?;
    let mut out = Vec::new();
    for entry in rd.flatten() {
        if out.len() >= 256 {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.is_empty()
            || name.len() > 120
            || name.starts_with('.')
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name.chars().any(srx_proto::is_invisible_or_control)
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let expected_png = lower.ends_with(".png");
        let expected_jpg = lower.ends_with(".jpg") || lower.ends_with(".jpeg");
        let expected_webp = lower.ends_with(".webp");
        if !(expected_png || expected_jpg || expected_webp) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_ASSET_BYTES as u64
        {
            continue;
        }
        let Ok(bytes) = read_regular_capped(&path, MAX_ASSET_BYTES, "vault asset") else {
            continue;
        };
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_ascii_lowercase();
        if head.contains("<svg")
            || head.contains("<!doctype")
            || head.contains("<html")
            || head.contains("<script")
        {
            continue;
        }
        let magic_ok = (expected_png && bytes.starts_with(b"\x89PNG\r\n\x1a\n"))
            || (expected_jpg && bytes.starts_with(&[0xFF, 0xD8, 0xFF]))
            || (expected_webp
                && bytes.len() >= 12
                && &bytes[0..4] == b"RIFF"
                && &bytes[8..12] == b"WEBP");
        if magic_ok {
            out.push((name, meta.len()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliTransclusionEntry {
    rel_path: String,
    text: String,
    secret_redacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliTransclusionKind {
    BlockRef,
    EmbedBlock,
    EmbedPage,
}

struct CliTransclusionToken {
    kind: CliTransclusionKind,
    target: String,
    key: String,
    raw: String,
}

fn cli_line_depth(line: &str) -> usize {
    if let Some(b) = line.bytes().next()
        && b == b'*'
    {
        let stars = line.bytes().take_while(|&c| c == b'*').count();
        if line.as_bytes().get(stars) == Some(&b' ') {
            return stars.saturating_sub(1);
        }
    }
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

fn cli_truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3).min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].trim_end().to_owned();
    out.push_str("...");
    out
}

fn cli_extract_transclusion_tokens(line: &str) -> Vec<CliTransclusionToken> {
    let mut out = Vec::new();
    let mut rest = line;
    while out.len() < 16 {
        let Some(pos) = rest.find("{{embed ") else {
            break;
        };
        let after = &rest[pos + 8..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let inner = after[..end].trim();
        let raw = format!("{{{{embed {inner}}}}}");
        if let Some(u) = inner.strip_prefix("((").and_then(|s| s.strip_suffix("))")) {
            let id = u.trim();
            if !id.is_empty() {
                out.push(CliTransclusionToken {
                    kind: CliTransclusionKind::EmbedBlock,
                    target: id.to_owned(),
                    key: format!("embed:(({id}))"),
                    raw,
                });
            }
        } else if let Some(p) = inner.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let slug = p.trim();
            if !slug.is_empty() {
                out.push(CliTransclusionToken {
                    kind: CliTransclusionKind::EmbedPage,
                    target: slug.to_owned(),
                    key: format!("[[{}]]", slug.to_ascii_lowercase()),
                    raw,
                });
            }
        }
        rest = &after[end + 2..];
    }
    let mut ref_rest = line;
    while out.len() < 16 {
        let Some(pos) = ref_rest.find("((") else {
            break;
        };
        let after = &ref_rest[pos + 2..];
        let Some(end) = after.find("))") else {
            break;
        };
        let id = after[..end].trim();
        if !id.is_empty()
            && !id.contains('(')
            && !id.contains(')')
            && !line.contains(&format!("{{{{embed (({id}))}}}}"))
        {
            out.push(CliTransclusionToken {
                kind: CliTransclusionKind::BlockRef,
                target: id.to_owned(),
                key: format!("(({id}))"),
                raw: format!("(({id}))"),
            });
        }
        ref_rest = &after[end + 2..];
    }
    out
}

fn cli_slug_keys(rel_path: &str) -> Vec<String> {
    let stripped = rel_path
        .strip_prefix("pages/")
        .or_else(|| rel_path.strip_prefix("journals/"))
        .unwrap_or(rel_path);
    let stem = stripped
        .strip_suffix(".md")
        .or_else(|| stripped.strip_suffix(".org"))
        .unwrap_or(stripped)
        .trim()
        .to_ascii_lowercase();
    if stem.is_empty() {
        return Vec::new();
    }
    let mut keys = vec![stem.clone()];
    let ns = stem.replace("___", "/");
    if ns != stem {
        keys.push(ns);
    }
    keys
}

fn cli_resolve_token(
    token: &CliTransclusionToken,
    vault_notes: &std::collections::BTreeMap<String, Vec<String>>,
    uuid_index: &std::collections::BTreeMap<String, (String, usize)>,
    page_index: &std::collections::BTreeMap<String, String>,
    secret_cache: &std::collections::BTreeMap<String, bool>,
    remaining_depth: u8,
    visited: &mut std::collections::BTreeSet<String>,
) -> Option<CliTransclusionEntry> {
    const REDACTED: &str = "[Secret content redacted]";
    const CYCLE: &str = "[Cycle or depth limit reached]";
    match token.kind {
        CliTransclusionKind::BlockRef | CliTransclusionKind::EmbedBlock => {
            let (rel_path, start_idx) = uuid_index.get(token.target.trim())?.clone();
            if secret_cache.get(&rel_path).copied().unwrap_or(false) {
                return Some(CliTransclusionEntry {
                    rel_path,
                    text: REDACTED.to_owned(),
                    secret_redacted: true,
                });
            }
            let visit_key = format!("b:{}", token.target.trim());
            if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
                return Some(CliTransclusionEntry {
                    rel_path,
                    text: CYCLE.to_owned(),
                    secret_redacted: false,
                });
            }
            let lines = vault_notes.get(&rel_path)?;
            let include_children = matches!(token.kind, CliTransclusionKind::EmbedBlock);
            let base_depth = lines.get(start_idx).map(|l| cli_line_depth(l)).unwrap_or(0);
            let mut parts = Vec::new();
            for (offset, line) in lines.iter().skip(start_idx).enumerate() {
                if parts.len() >= 8 {
                    break;
                }
                let trimmed = line.trim();
                let is_heading = trimmed.starts_with("- ")
                    || (trimmed.starts_with('*') && trimmed.contains("* "));
                if offset > 0
                    && is_heading
                    && (!include_children || cli_line_depth(line) <= base_depth)
                {
                    break;
                }
                if let Some((k, _)) = trimmed.split_once("::")
                    && matches!(
                        k.trim().to_ascii_lowercase().as_str(),
                        "id" | "collapsed" | "template" | "template-including-parent" | "heading"
                    )
                {
                    continue;
                }
                let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
                let mut expanded = body.to_owned();
                for inner in cli_extract_transclusion_tokens(body) {
                    if let Some(sub) = cli_resolve_token(
                        &inner,
                        vault_notes,
                        uuid_index,
                        page_index,
                        secret_cache,
                        remaining_depth - 1,
                        visited,
                    ) {
                        expanded = expanded.replace(&inner.raw, &sub.text);
                    }
                }
                if !expanded.trim().is_empty() {
                    parts.push(expanded.trim().to_owned());
                }
            }
            visited.remove(&visit_key);
            let joined = if include_children {
                parts.join("\n")
            } else {
                parts.join(" ")
            };
            Some(CliTransclusionEntry {
                rel_path,
                text: cli_truncate_utf8(&joined, 512),
                secret_redacted: false,
            })
        }
        CliTransclusionKind::EmbedPage => {
            let rel_path = page_index
                .get(&token.target.trim().to_ascii_lowercase())?
                .clone();
            if secret_cache.get(&rel_path).copied().unwrap_or(false) {
                return Some(CliTransclusionEntry {
                    rel_path,
                    text: REDACTED.to_owned(),
                    secret_redacted: true,
                });
            }
            let visit_key = format!("p:{}", rel_path.to_ascii_lowercase());
            if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
                return Some(CliTransclusionEntry {
                    rel_path,
                    text: CYCLE.to_owned(),
                    secret_redacted: false,
                });
            }
            let lines = vault_notes.get(&rel_path)?;
            let mut parts = Vec::new();
            for line in lines {
                if parts.len() >= 8 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((k, _)) = trimmed.split_once("::")
                    && matches!(
                        k.trim().to_ascii_lowercase().as_str(),
                        "id" | "alias"
                            | "aliases"
                            | "collapsed"
                            | "template"
                            | "template-including-parent"
                            | "heading"
                    )
                {
                    continue;
                }
                let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
                let mut expanded = body.to_owned();
                for inner in cli_extract_transclusion_tokens(body) {
                    if let Some(sub) = cli_resolve_token(
                        &inner,
                        vault_notes,
                        uuid_index,
                        page_index,
                        secret_cache,
                        remaining_depth - 1,
                        visited,
                    ) {
                        expanded = expanded.replace(&inner.raw, &sub.text);
                    }
                }
                if !expanded.trim().is_empty() {
                    parts.push(expanded.trim().to_owned());
                }
            }
            visited.remove(&visit_key);
            Some(CliTransclusionEntry {
                rel_path,
                text: cli_truncate_utf8(&parts.join("\n"), 512),
                secret_redacted: false,
            })
        }
    }
}

fn resolve_cli_vault_transclusions(
    vault_root: &Path,
    rel_path: &str,
    max_depth: u8,
) -> Result<std::collections::BTreeMap<String, CliTransclusionEntry>, String> {
    if !srx_policy::is_safe_vault_rel_path(rel_path) {
        return Err(format!("unsafe vault relative path: {rel_path}"));
    }
    let active_full = vault_root.join(rel_path);
    let active_bytes = read_regular_capped(&active_full, MAX_OUTLINER_FILE_BYTES, rel_path)?;
    let active_text =
        String::from_utf8(active_bytes).map_err(|_| format!("{rel_path} must be valid UTF-8"))?;
    let mut vault_notes = std::collections::BTreeMap::new();
    let mut secret_cache = std::collections::BTreeMap::new();
    let mut uuid_index = std::collections::BTreeMap::new();
    let mut page_index = std::collections::BTreeMap::new();

    let mut raw_files = vec![(rel_path.to_owned(), active_text)];
    let mut scanned = 0usize;
    for dir_name in ["pages", "journals"] {
        let dir = vault_root.join(dir_name);
        let Ok(dmeta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if scanned >= 256 {
                break;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !(name.ends_with(".md") || name.ends_with(".org")) || name.starts_with('.') {
                continue;
            }
            let rel = format!("{dir_name}/{name}");
            if rel == rel_path {
                continue;
            }
            let full = entry.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
                continue;
            }
            let Ok(bytes) = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &rel) else {
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            raw_files.push((rel, text));
            scanned += 1;
        }
    }

    let matcher = srx_policy::LinearSecretMatcher::default();
    for (rel, text) in raw_files {
        let is_sec = matches!(
            srx_policy::SecretMatcher::scan(&matcher, text.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        );
        secret_cache.insert(rel.clone(), is_sec);
        let lines: Vec<String> = text
            .lines()
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect();
        let mut seen_body = false;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("- ") || (trimmed.starts_with('*') && trimmed.contains("* ")) {
                seen_body = true;
            }
            if let Some((k, v)) = trimmed.split_once("::") {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "id" && !v.trim().is_empty() {
                    let block_idx = idx.saturating_sub(1);
                    uuid_index
                        .entry(v.trim().to_owned())
                        .or_insert_with(|| (rel.clone(), block_idx));
                } else if !seen_body && (kl == "alias" || kl == "aliases") {
                    for alias in v.split(',') {
                        let a = alias.trim().to_ascii_lowercase();
                        if !a.is_empty() {
                            page_index.entry(a).or_insert_with(|| rel.clone());
                        }
                    }
                }
            } else if !seen_body
                && let Some(alias_val) = trimmed
                    .strip_prefix("#+ALIAS:")
                    .or_else(|| trimmed.strip_prefix("#+alias:"))
            {
                for alias in alias_val.split(',') {
                    let a = alias.trim().to_ascii_lowercase();
                    if !a.is_empty() {
                        page_index.entry(a).or_insert_with(|| rel.clone());
                    }
                }
            }
        }
        for key in cli_slug_keys(&rel) {
            page_index.entry(key).or_insert_with(|| rel.clone());
        }
        vault_notes.insert(rel, lines);
    }

    let depth_limit = max_depth.clamp(1, 4);
    let mut results = std::collections::BTreeMap::new();
    if let Some(host_lines) = vault_notes.get(rel_path) {
        for line in host_lines {
            if results.len() >= 64 {
                break;
            }
            for token in cli_extract_transclusion_tokens(line) {
                if results.len() >= 64 {
                    break;
                }
                if let std::collections::btree_map::Entry::Vacant(e) =
                    results.entry(token.key.clone())
                {
                    let mut visited = std::collections::BTreeSet::new();
                    if let Some(entry) = cli_resolve_token(
                        &token,
                        &vault_notes,
                        &uuid_index,
                        &page_index,
                        &secret_cache,
                        depth_limit,
                        &mut visited,
                    ) {
                        e.insert(entry);
                    }
                }
            }
        }
    }
    Ok(results)
}

fn cli_query_col_key(raw: &str) -> Option<&'static str> {
    match raw
        .trim()
        .trim_start_matches(':')
        .to_ascii_lowercase()
        .as_str()
    {
        "page" => Some("page"),
        "task" | "marker" => Some("task"),
        "priority" => Some("priority"),
        "due" | "scheduled" | "deadline" => Some("due"),
        "block" | "body" | "content" => Some("block"),
        "path" => Some("path"),
        "ord" | "order" => Some("ord"),
        _ => None,
    }
}

fn cli_query_col_header(key: &str) -> &'static str {
    match key {
        "page" => "Page",
        "task" => "Task",
        "priority" => "Priority",
        "due" => "Due",
        "block" => "Block",
        "path" => "Path",
        "ord" => "Ord",
        _ => "Col",
    }
}

fn cli_format_ymd(ns: i64) -> String {
    let days = ns.div_euclid(1_000_000_000).div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn format_cli_query_table(
    rows: &[srx_proto::GraphQueryRow],
    sort: Option<&str>,
    desc: bool,
    cols: Option<&str>,
) -> Result<String, String> {
    let columns: Vec<&'static str> = match cols {
        Some(raw) if !raw.trim().is_empty() => {
            let mut parsed = Vec::new();
            for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
                if tok.trim().is_empty() {
                    continue;
                }
                let key = cli_query_col_key(tok)
                    .ok_or_else(|| format!("unknown query table column: {tok}"))?;
                if !parsed.contains(&key) && parsed.len() < 8 {
                    parsed.push(key);
                }
            }
            if parsed.is_empty() {
                vec!["page", "task", "priority", "due", "block"]
            } else {
                parsed
            }
        }
        _ => vec!["page", "task", "priority", "due", "block"],
    };
    let sort_key = match sort {
        Some(s) if !s.trim().is_empty() => Some(cli_query_col_key(s).ok_or_else(|| {
            format!("unknown sort column (use page|task|priority|due|block|path|ord): {s}")
        })?),
        _ => None,
    };
    if rows.is_empty() {
        return Ok("No matching rows.\n".to_owned());
    }
    let mut ordered: Vec<&srx_proto::GraphQueryRow> = rows.iter().take(200).collect();
    if let Some(sk) = sort_key {
        ordered.sort_by(|a, b| {
            let primary = match sk {
                "page" => a
                    .slug
                    .to_ascii_lowercase()
                    .cmp(&b.slug.to_ascii_lowercase()),
                "task" => a
                    .task_state
                    .as_deref()
                    .unwrap_or("ZZZ")
                    .cmp(b.task_state.as_deref().unwrap_or("ZZZ")),
                "priority" => a
                    .priority
                    .unwrap_or(u8::MAX)
                    .cmp(&b.priority.unwrap_or(u8::MAX)),
                "due" => a
                    .due_ns
                    .unwrap_or(i64::MAX)
                    .cmp(&b.due_ns.unwrap_or(i64::MAX)),
                "block" => a
                    .body_redacted
                    .to_ascii_lowercase()
                    .cmp(&b.body_redacted.to_ascii_lowercase()),
                "path" => a.rel_path.cmp(&b.rel_path),
                "ord" => a.ord.cmp(&b.ord),
                _ => std::cmp::Ordering::Equal,
            };
            let directed = if desc { primary.reverse() } else { primary };
            directed.then_with(|| a.slug.cmp(&b.slug).then_with(|| a.ord.cmp(&b.ord)))
        });
    }
    let headers: Vec<&str> = columns.iter().map(|k| cli_query_col_header(k)).collect();
    let mut out = format!(
        "| {} |\n| {} |\n",
        headers.join(" | "),
        vec!["---"; columns.len()].join(" | ")
    );
    for row in ordered {
        let cells: Vec<String> = columns
            .iter()
            .map(|k| {
                let raw = match *k {
                    "page" => row.slug.clone(),
                    "task" => row.task_state.clone().unwrap_or_else(|| "NOTE".to_owned()),
                    "priority" => match row.priority {
                        Some(1) => "[#A]".to_owned(),
                        Some(2) => "[#B]".to_owned(),
                        Some(3) => "[#C]".to_owned(),
                        _ => "-".to_owned(),
                    },
                    "due" => row
                        .due_ns
                        .map(cli_format_ymd)
                        .unwrap_or_else(|| "-".to_owned()),
                    "block" => row.body_redacted.replace(['\r', '\n'], " "),
                    "path" => row.rel_path.clone(),
                    "ord" => row.ord.to_string(),
                    _ => "-".to_owned(),
                };
                let trimmed = raw.trim();
                let capped = if trimmed.chars().count() > 160 {
                    let mut s: String = trimmed.chars().take(157).collect();
                    s.push_str("...");
                    s
                } else {
                    trimmed.to_owned()
                };
                capped.replace('|', "\\|")
            })
            .collect();
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliAliasMention {
    src_rel_path: String,
    block_idx: usize,
    alias: String,
    snippet: String,
}

fn load_cli_vault_notes(vault_root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut scanned = 0usize;
    for dir_name in ["pages", "journals"] {
        let dir = vault_root.join(dir_name);
        let Ok(dmeta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if scanned >= 256 {
                break;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !(name.ends_with(".md") || name.ends_with(".org")) || name.starts_with('.') {
                continue;
            }
            let full = entry.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
                continue;
            }
            let rel = format!("{dir_name}/{name}");
            let Ok(bytes) = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &rel) else {
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            out.insert(rel, text);
            scanned += 1;
        }
    }
    out
}

fn extract_cli_header_aliases(text: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("- ") || (trimmed.starts_with('*') && trimmed.contains("* ")) {
            break;
        }
        let val = if let Some((k, v)) = trimmed.split_once("::") {
            let kl = k.trim().to_ascii_lowercase();
            (kl == "alias" || kl == "aliases").then_some(v)
        } else {
            trimmed
                .strip_prefix("#+ALIAS:")
                .or_else(|| trimmed.strip_prefix("#+alias:"))
        };
        if let Some(v) = val {
            for raw in v.split(',') {
                let a = raw.trim();
                if !a.is_empty()
                    && !a.chars().any(srx_proto::is_invisible_or_control)
                    && !aliases.iter().any(|e: &String| e.eq_ignore_ascii_case(a))
                    && aliases.len() < 32
                {
                    aliases.push(a.to_owned());
                }
            }
        }
    }
    aliases
}

fn list_cli_vault_aliases(vault_root: &Path) -> std::collections::BTreeMap<String, String> {
    let notes = load_cli_vault_notes(vault_root);
    let mut index = std::collections::BTreeMap::new();
    for (rel, text) in &notes {
        for alias in extract_cli_header_aliases(text) {
            index
                .entry(alias.to_ascii_lowercase())
                .or_insert_with(|| rel.clone());
        }
    }
    index
}

fn resolve_cli_vault_alias(vault_root: &Path, slug_or_alias: &str) -> Option<String> {
    let needle = slug_or_alias.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let notes = load_cli_vault_notes(vault_root);
    for rel in notes.keys() {
        if cli_slug_keys(rel).iter().any(|k| k == &needle) {
            return Some(rel.clone());
        }
    }
    let mut index = std::collections::BTreeMap::new();
    for (rel, text) in &notes {
        for alias in extract_cli_header_aliases(text) {
            index
                .entry(alias.to_ascii_lowercase())
                .or_insert_with(|| rel.clone());
        }
    }
    index.get(&needle).cloned()
}

fn cli_has_unlinked_plain_mention(line: &str, needle: &str) -> bool {
    let lower_line = line.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if lower_needle.is_empty() {
        return false;
    }
    let bytes = lower_line.as_bytes();
    let mut masked = vec![false; bytes.len()];
    let mut in_code = false;
    let mut in_link = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'`') {
            in_code = !in_code;
            masked[i] = true;
            i += 1;
            continue;
        }
        if !in_code && bytes.get(i) == Some(&b'[') && bytes.get(i + 1) == Some(&b'[') {
            in_link = true;
            masked[i] = true;
            masked[i + 1] = true;
            i += 2;
            continue;
        }
        if in_link && bytes.get(i) == Some(&b']') && bytes.get(i + 1) == Some(&b']') {
            masked[i] = true;
            masked[i + 1] = true;
            in_link = false;
            i += 2;
            continue;
        }
        if in_code || in_link {
            masked[i] = true;
        }
        i += 1;
    }
    let mut from = 0usize;
    while let Some(rel) = lower_line[from..].find(&lower_needle) {
        let start = from + rel;
        let end = start + lower_needle.len();
        let is_masked = masked[start..end].iter().any(|&v| v);
        let left_ok = start == 0
            || lower_line[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        let right_ok = end >= lower_line.len()
            || lower_line[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        if !is_masked && left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn find_cli_unlinked_alias_mentions(
    vault_root: &Path,
    page_or_alias: &str,
) -> Result<Vec<CliAliasMention>, String> {
    let notes = load_cli_vault_notes(vault_root);
    let needle = page_or_alias.trim().to_ascii_lowercase();
    let canon_rel = notes
        .keys()
        .find(|rel| cli_slug_keys(rel).iter().any(|k| k == &needle))
        .cloned()
        .or_else(|| {
            notes.iter().find_map(|(rel, text)| {
                extract_cli_header_aliases(text)
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&needle))
                    .then(|| rel.clone())
            })
        })
        .ok_or_else(|| format!("page or alias not found: {page_or_alias}"))?;
    let canon_text = notes.get(&canon_rel).map(String::as_str).unwrap_or("");
    let aliases = extract_cli_header_aliases(canon_text);
    if aliases.is_empty() {
        return Ok(Vec::new());
    }
    let matcher = srx_policy::LinearSecretMatcher::default();
    let mut hits = Vec::new();
    for (rel, text) in &notes {
        if hits.len() >= 64 {
            break;
        }
        if rel == &canon_rel
            || matches!(
                srx_policy::SecretMatcher::scan(&matcher, text.as_bytes()),
                srx_policy::ScrubStatus::SecretFound { .. }
            )
        {
            continue;
        }
        let mut block_idx = 0usize;
        for line in text.lines() {
            if hits.len() >= 64 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("- ") || (trimmed.starts_with('*') && trimmed.contains("* ")) {
                let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
                for alias in &aliases {
                    if hits.len() >= 64 {
                        break;
                    }
                    if cli_has_unlinked_plain_mention(body, alias) {
                        let snippet: String = body.chars().take(160).collect();
                        hits.push(CliAliasMention {
                            src_rel_path: rel.clone(),
                            block_idx,
                            alias: alias.clone(),
                            snippet,
                        });
                    }
                }
                block_idx += 1;
            }
        }
    }
    Ok(hits)
}

const CLI_MAX_NAMESPACE_DEPTH: usize = 16;
const CLI_MAX_NAMESPACE_NODES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliNamespaceCrumb {
    label: String,
    full_slug: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliNamespaceNode {
    slug: String,
    rel_path: String,
    leaf: String,
    depth: usize,
    direct_child: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CliNamespaceHierarchy {
    prefix: String,
    breadcrumbs: Vec<CliNamespaceCrumb>,
    children: Vec<CliNamespaceNode>,
}

fn cli_normalize_namespace_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
    {
        return None;
    }
    let replaced = trimmed.replace("___", "/");
    let mut segs = Vec::new();
    for seg in replaced.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." || s.starts_with('.') {
            return None;
        }
        segs.push(s.to_ascii_lowercase());
        if segs.len() > CLI_MAX_NAMESPACE_DEPTH {
            return None;
        }
    }
    (!segs.is_empty()).then(|| segs.join("/"))
}

fn cli_namespace_slug_from_rel_path(rel_path: &str) -> Option<String> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.starts_with('.') || *p == "..")
    {
        return None;
    }
    if parts
        .first()
        .is_some_and(|p| p.eq_ignore_ascii_case("journals"))
    {
        return None;
    }
    let without_ext = trimmed
        .strip_suffix(".md")
        .or_else(|| trimmed.strip_suffix(".org"))?;
    let body = match without_ext.split_once('/') {
        Some((_dir, rest)) => rest,
        None => without_ext,
    };
    cli_normalize_namespace_slug(body)
}

fn cli_walk_vault_pages_dir(abs_dir: &Path, rel_dir: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 4 || out.len() >= CLI_MAX_NAMESPACE_NODES {
        return;
    }
    let Ok(dmeta) = std::fs::symlink_metadata(abs_dir) else {
        return;
    };
    if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(abs_dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if out.len() >= CLI_MAX_NAMESPACE_NODES {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || name.contains('/') || name.contains('\\') {
            continue;
        }
        let full = entry.path();
        let Ok(fmeta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if fmeta.file_type().is_symlink() {
            continue;
        }
        let rel = format!("{rel_dir}/{name}");
        if fmeta.file_type().is_dir() {
            cli_walk_vault_pages_dir(&full, &rel, depth.saturating_add(1), out);
        } else if fmeta.file_type().is_file() && (name.ends_with(".md") || name.ends_with(".org")) {
            out.push(rel);
        }
    }
}

fn cli_list_vault_page_rel_paths(vault_root: &Path) -> Vec<String> {
    let settings = read_cli_vault_settings(vault_root);
    let pages_dir = settings.pages_dir.trim_matches('/');
    if pages_dir.is_empty()
        || pages_dir.contains('\\')
        || pages_dir
            .split('/')
            .any(|seg| seg.is_empty() || seg.starts_with('.') || seg == "..")
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    cli_walk_vault_pages_dir(&vault_root.join(pages_dir), pages_dir, 0, &mut out);
    out.sort();
    out
}

fn parse_cli_journal_ymd(stem: &str) -> Option<(i32, u32, u32)> {
    let b = stem.as_bytes();
    if b.len() < 10 {
        return None;
    }
    let sep1 = b[4];
    let sep2 = b[7];
    if (sep1 != b'-' && sep1 != b'_') || sep1 != sep2 {
        return None;
    }
    let y: i32 = stem.get(0..4)?.parse().ok()?;
    let m: u32 = stem.get(5..7)?.parse().ok()?;
    let d: u32 = stem.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, m, d))
}

fn collect_cli_journal_list(
    root: &Path,
    journals_dir: &str,
    limit: usize,
) -> Vec<(String, String, String)> {
    let j_rel = journals_dir.trim_matches('/');
    if j_rel.is_empty() || limit == 0 {
        return Vec::new();
    }
    let j_dir = root.join(j_rel);
    if !std::fs::symlink_metadata(&j_dir).is_ok_and(|m| m.file_type().is_dir()) {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(&j_dir) else {
        return Vec::new();
    };
    let mut dated: Vec<((i32, u32, u32), String, String)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(stem) = name_str
            .strip_suffix(".md")
            .or_else(|| name_str.strip_suffix(".org"))
        else {
            continue;
        };
        if let Some(ymd) = parse_cli_journal_ymd(stem) {
            dated.push((ymd, format!("{j_rel}/{name_str}"), stem.to_owned()));
        }
    }
    dated.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let matcher = srx_policy::LinearSecretMatcher::default();
    let mut out = Vec::with_capacity(dated.len().min(limit));
    for (_ymd, rel, label) in dated.into_iter().take(limit) {
        let target = root.join(&rel);
        let Ok(bytes) = read_regular_capped(&target, MAX_JOURNAL_FILE_BYTES, &rel) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let first_line = text
            .lines()
            .map(|l| l.trim().trim_start_matches(['-', '*', ' ']).trim())
            .find(|l| !l.is_empty())
            .unwrap_or("");
        let preview = if first_line.is_empty() {
            String::new()
        } else if matches!(
            srx_policy::SecretMatcher::scan(&matcher, first_line.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            "[redacted secret]".to_owned()
        } else {
            first_line.chars().take(80).collect()
        };
        out.push((label, rel, preview));
    }
    out
}

fn cli_collect_namespace_hierarchy(vault_root: &Path, prefix: &str) -> CliNamespaceHierarchy {
    let raw_prefix = prefix.trim();
    let (norm_prefix, breadcrumbs, match_prefix) = if raw_prefix.is_empty() {
        (String::new(), Vec::new(), None)
    } else {
        let Some(norm) = cli_normalize_namespace_slug(raw_prefix) else {
            return CliNamespaceHierarchy::default();
        };
        let mut crumbs = Vec::new();
        let mut acc = String::new();
        for seg in norm.split('/').take(CLI_MAX_NAMESPACE_DEPTH) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            crumbs.push(CliNamespaceCrumb {
                label: seg.to_owned(),
                full_slug: acc.clone(),
            });
        }
        let mp = format!("{norm}/");
        (norm, crumbs, Some(mp))
    };
    let mut nodes: std::collections::BTreeMap<String, CliNamespaceNode> =
        std::collections::BTreeMap::new();
    for rel in cli_list_vault_page_rel_paths(vault_root) {
        if nodes.len() >= CLI_MAX_NAMESPACE_NODES {
            break;
        }
        let Some(slug) = cli_namespace_slug_from_rel_path(&rel) else {
            continue;
        };
        let depth = match &match_prefix {
            Some(mp) => {
                let Some(tail) = slug.strip_prefix(mp.as_str()) else {
                    continue;
                };
                if tail.is_empty() {
                    continue;
                }
                tail.matches('/').count()
            }
            None => slug.matches('/').count(),
        };
        let leaf = slug.rsplit('/').next().unwrap_or(&slug).to_owned();
        nodes
            .entry(slug.clone())
            .or_insert_with(|| CliNamespaceNode {
                slug,
                rel_path: rel,
                leaf,
                depth,
                direct_child: depth == 0,
            });
    }
    CliNamespaceHierarchy {
        prefix: norm_prefix,
        breadcrumbs,
        children: nodes.into_values().collect(),
    }
}

fn cli_format_namespace_hierarchy(h: &CliNamespaceHierarchy) -> String {
    let mut buf = String::new();
    if !h.breadcrumbs.is_empty() {
        let trail = h
            .breadcrumbs
            .iter()
            .map(|c| c.label.as_str())
            .collect::<Vec<_>>()
            .join(" / ");
        buf.push_str(&format!("Namespace: {trail}\n"));
    }
    if h.children.is_empty() {
        buf.push_str("No namespace pages found.\n");
        return buf;
    }
    for node in &h.children {
        let indent = "  ".repeat(node.depth.min(CLI_MAX_NAMESPACE_DEPTH));
        buf.push_str(&format!("{indent}- {} ({})\n", node.slug, node.rel_path));
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_open_reads_large_journal_above_flat_parser_cap() {
        // A journal larger than the flat-parser cap, but within the daemon 2 MiB
        // limit, must still open from the command line. The daemon writes the
        // journal with the 2 MiB patch limit, so the command-line read must
        // accept the same size.
        let dir = std::env::temp_dir().join(format!("srx-journal-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        let rel = journal_rel_path_for_vault(Some(&dir), None)
            .unwrap_or_else(|e| panic!("journal rel path: {e}"));
        let mut body = String::new();
        while body.len() <= MAX_OUTLINER_FILE_BYTES + 4096 {
            body.push_str("- old journal entry padding padding padding padding\n");
        }
        assert!(body.len() > MAX_OUTLINER_FILE_BYTES);
        assert!(body.len() < MAX_JOURNAL_FILE_BYTES);
        std::fs::write(dir.join(&rel), &body).unwrap_or_else(|e| panic!("write journal: {e}"));
        let action = JournalAction::Open {
            vault: Some(dir.clone()),
            date: None,
            state_dir: None,
            json: true,
        };
        // The unmarked vault needs no daemon, so this reads the file directly.
        // The old 600 KiB cap made this read fail; the journal cap now accepts it.
        let _exit = cmd_journal(action, true)
            .unwrap_or_else(|e| panic!("journal open failed on large journal: {e}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_slug_collisions_detects_files_that_share_one_slug() {
        // Note.md and note.md map to one slug, so a case-sensitive disk holds both
        // while the index keeps one page only.
        assert_eq!(
            cli_page_slug_from_rel("pages/Note.md", "pages", "journals").as_deref(),
            Some("note")
        );
        assert_eq!(
            cli_page_slug_from_rel("pages/note.md", "pages", "journals").as_deref(),
            Some("note")
        );

        let base = std::env::temp_dir().join(format!(
            "srx-cli-slug-collision-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let vault = base.join("vault");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        // note.md and note.org are distinct files on any disk, yet share slug "note".
        std::fs::write(vault.join("pages/note.md"), "- md body\n")
            .unwrap_or_else(|e| panic!("write note.md: {e}"));
        std::fs::write(vault.join("pages/note.org"), "* org body\n")
            .unwrap_or_else(|e| panic!("write note.org: {e}"));
        // alpha.md stands alone and must not report a collision.
        std::fs::write(vault.join("pages/alpha.md"), "- alpha\n")
            .unwrap_or_else(|e| panic!("write alpha: {e}"));

        let collisions = vault_slug_collisions(&vault);
        assert_eq!(
            collisions.len(),
            1,
            "exactly one colliding slug: {collisions:?}"
        );
        let (slug, paths) = &collisions[0];
        assert_eq!(slug, "note");
        assert_eq!(paths.len(), 2, "both files reported: {paths:?}");
        assert!(paths.iter().any(|p| p == "pages/note.md"), "{paths:?}");
        assert!(paths.iter().any(|p| p == "pages/note.org"), "{paths:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn utc_date_conversion_and_journal_rel_path_format() {
        assert_eq!(unix_secs_to_utc_ymd(0), (1970, 1, 1));
        assert_eq!(unix_secs_to_utc_ymd(1_766_707_200), (2025, 12, 26));
        assert_eq!(
            journal_rel_path(Some("2026-12-26")).ok().as_deref(),
            Some("journals/2026_12_26.md")
        );
        assert_eq!(
            journal_rel_path(Some("2026_01_05")).ok().as_deref(),
            Some("journals/2026_01_05.md")
        );
        assert!(journal_rel_path(Some("../bad")).is_err());
        assert!(journal_rel_path(Some("2026-1-5")).is_err());
    }

    #[test]
    fn unmarked_vault_hint_fires_only_for_empty_unmarked_folders() {
        let base = std::env::temp_dir().join(format!(
            "srx-cli-unmarked-hint-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));

        // A plain Markdown folder with no marker names both markers when empty.
        let plain = base.join("plain");
        std::fs::create_dir_all(plain.join("pages")).unwrap_or_else(|e| panic!("mkdir plain: {e}"));
        std::fs::write(plain.join("pages/alpha.md"), "- Alpha\n")
            .unwrap_or_else(|e| panic!("write alpha: {e}"));
        let hint = unmarked_vault_hint(&plain, true).unwrap_or_else(|| panic!("expected hint"));
        assert!(hint.contains(".srx/vault.toml"), "{hint}");
        assert!(hint.contains("logseq/config.edn"), "{hint}");
        assert!(hint.contains("pages/ or journals/"), "{hint}");
        // A non-empty result stays silent even when unmarked.
        assert!(unmarked_vault_hint(&plain, false).is_none());

        // A `.srx/vault.toml` marker silences the hint for an empty result.
        let srx_marked = base.join("srx");
        std::fs::create_dir_all(srx_marked.join(".srx"))
            .unwrap_or_else(|e| panic!("mkdir srx: {e}"));
        std::fs::write(srx_marked.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        assert!(unmarked_vault_hint(&srx_marked, true).is_none());

        // A `logseq/config.edn` marker silences the hint for an empty result.
        let logseq_marked = base.join("logseq");
        std::fs::create_dir_all(logseq_marked.join("logseq"))
            .unwrap_or_else(|e| panic!("mkdir logseq: {e}"));
        std::fs::write(logseq_marked.join("logseq/config.edn"), "{}\n")
            .unwrap_or_else(|e| panic!("write config.edn: {e}"));
        assert!(unmarked_vault_hint(&logseq_marked, true).is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_vault_pages_lists_pages_above_the_cap() {
        let base = std::env::temp_dir().join(format!(
            "srx-cli-oversized-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));

        // A marked vault with one oversized top-level page, one nested oversized page, and one small page.
        let vault = base.join("vault");
        std::fs::create_dir_all(vault.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(vault.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::create_dir_all(vault.join("pages/sub"))
            .unwrap_or_else(|e| panic!("mkdir pages/sub: {e}"));

        let big = "- line\n".repeat(MAX_OUTLINER_FILE_BYTES / 4 + 1024);
        assert!(
            big.len() > MAX_OUTLINER_FILE_BYTES,
            "fixture must exceed the cap"
        );
        std::fs::write(vault.join("pages/big.md"), &big)
            .unwrap_or_else(|e| panic!("write big: {e}"));
        std::fs::write(vault.join("pages/sub/huge.md"), &big)
            .unwrap_or_else(|e| panic!("write huge: {e}"));
        std::fs::write(vault.join("pages/small.md"), "- tiny\n")
            .unwrap_or_else(|e| panic!("write small: {e}"));

        let found = oversized_vault_pages(&vault);
        assert_eq!(
            found,
            vec!["pages/big.md".to_owned(), "pages/sub/huge.md".to_owned()],
            "oversized pages are sorted, include nested pages, and exclude small pages: {found:?}"
        );

        // An unmarked folder names no page even with an oversized file: the index never scans it.
        let unmarked = base.join("unmarked");
        std::fs::create_dir_all(unmarked.join("pages"))
            .unwrap_or_else(|e| panic!("mkdir unmarked pages: {e}"));
        std::fs::write(unmarked.join("pages/big.md"), &big)
            .unwrap_or_else(|e| panic!("write unmarked big: {e}"));
        assert!(
            oversized_vault_pages(&unmarked).is_empty(),
            "an unmarked folder yields no oversized notice"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_home_and_favorites_toggle_persist_and_run_cmd_notes() {
        let dir = std::env::temp_dir().join(format!("srx-cli-fav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::write(dir.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"arch\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        std::fs::write(dir.join("pages/arch.md"), "- Arch\n")
            .unwrap_or_else(|e| panic!("write arch.md: {e}"));

        let settings = read_cli_vault_settings(&dir);
        assert_eq!(settings.default_home.as_deref(), Some("arch"));
        assert!(toggle_cli_vault_favorite(&dir, "../bad").is_err());

        let home_rc = cmd_notes(
            NotesAction::Home {
                vault: Some(dir.clone()),
                state_dir: None,
                json: true,
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd home: {e}"));
        assert_eq!(home_rc, ExitCode::SUCCESS);

        let add_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::Toggle {
                    slug: "arch".to_owned(),
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd toggle add: {e}"));
        assert_eq!(add_rc, ExitCode::SUCCESS);

        let raw = std::fs::read_to_string(dir.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("read logseq.toml: {e}"));
        assert!(raw.contains("default_home = \"arch\""), "{raw}");
        assert!(raw.contains("favorites = [\"arch\"]"), "{raw}");

        let list_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::List {
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd list: {e}"));
        assert_eq!(list_rc, ExitCode::SUCCESS);

        let rem_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::Toggle {
                    slug: "arch".to_owned(),
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd toggle remove: {e}"));
        assert_eq!(rem_rc, ExitCode::SUCCESS);
        assert!(read_cli_vault_settings(&dir).favorites.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_toggle_task_changes_only_the_planning_dates_of_the_task() {
        let done = |src: &str, idx: usize| {
            let op = compute_cli_toggle_task_op(src, idx, false)
                .unwrap_or_else(|| panic!("missing op for {src:?}"));
            let mut out = src.to_owned();
            out.replace_range(
                op.start_byte as usize..op.end_byte as usize,
                &op.replacement,
            );
            out
        };
        // A date in the title, in a paragraph below, or in a code sample stays.
        let src = "Intro.\n\n- DOING Pay <2026-01-05 Mon +1w>\n  SCHEDULED: <2026-01-31 Sat +1m>\n  \x60\x60\x60\n  SCHEDULED: <2026-01-31 Sat +1m>\n  \x60\x60\x60\n\nMeeting <2026-03-01 Sun +1w>\n\n- TODO Next\n";
        assert_eq!(
            done(src, 0),
            src.replacen("DOING", "TODO", 1).replacen(
                "SCHEDULED: <2026-01-31 Sat +1m>",
                "SCHEDULED: <2026-02-28 Sat +1m>",
                1
            )
        );
        // The planning text can follow the title.
        assert_eq!(
            done("- DOING Pay DEADLINE: <2026-01-31 Sat +1m>\n", 0),
            "- TODO Pay DEADLINE: <2026-02-28 Sat +1m>\n"
        );
        // Without planning text, the task goes to DONE and no date moves.
        let src = "- DOING Pay\n\nMeeting <2026-03-01 Sun +1w>\n";
        assert_eq!(done(src, 0), src.replacen("DOING", "DONE", 1));
        // A label in the middle of a sentence below the task is not planning text.
        let src = "- DOING Pay\n  See SCHEDULED: <2026-03-01 Sun +1w>\n";
        assert_eq!(done(src, 0), src.replacen("DOING", "DONE", 1));
    }

    #[test]
    fn cli_toggle_task_handles_canceled_waiting_org_and_later_now() {
        let apply = |src: &str, idx: usize, later_now: bool| {
            let op = compute_cli_toggle_task_op(src, idx, later_now)
                .unwrap_or_else(|| panic!("missing op for {src:?} #{idx}"));
            let mut out = src.to_owned();
            out.replace_range(
                op.start_byte as usize..op.end_byte as usize,
                &op.replacement,
            );
            out
        };
        assert_eq!(apply("- CANCELED Old\n", 0, false), "- TODO Old\n");
        assert_eq!(apply("- CANCELLED Old\n", 0, true), "- LATER Old\n");
        assert_eq!(apply("- WAITING On Bob\n", 0, false), "- DOING On Bob\n");
        assert_eq!(apply("** LATER Plan\n", 0, true), "** NOW Plan\n");
        assert_eq!(apply("** Plain\n", 0, false), "** TODO Plain\n");
    }

    #[test]
    fn toggle_task_reports_failure_when_the_daemon_refuses_the_write() {
        // A conflict (stale hash) and a paused secret-save both write zero bytes.
        // `outliner_patch_write_blocked` must report both as failures, so the
        // command never exits success on a save that did not reach disk.
        let conflict = OutlinerPatchFileResp {
            new_blake3: [0u8; 32],
            bytes_written: 0,
            conflict: true,
            diagnostic: Some("expected_blake3 mismatch; reload before saving".to_owned()),
        };
        let secret_paused = OutlinerPatchFileResp {
            new_blake3: [0u8; 32],
            bytes_written: 0,
            conflict: false,
            diagnostic: Some("secret_detected: auto-save paused".to_owned()),
        };
        let written = OutlinerPatchFileResp {
            new_blake3: [1u8; 32],
            bytes_written: 12,
            conflict: false,
            diagnostic: None,
        };
        assert!(outliner_patch_write_blocked(&conflict));
        // The old command checked only `conflict`, so this case wrongly succeeded.
        assert!(outliner_patch_write_blocked(&secret_paused));
        assert!(!outliner_patch_write_blocked(&written));
    }

    /// Reference copy of the earlier keyword-only toggle. The new command must
    /// match this byte for byte, outside the repeater case.
    fn reference_old_toggle(
        text: &str,
        block_idx: usize,
        later_now: bool,
    ) -> Option<(usize, usize, String)> {
        let mut offset = 0usize;
        let mut cur_bullet = 0usize;
        for seg in text.split_inclusive('\n') {
            let no_nl = seg
                .strip_suffix("\r\n")
                .or_else(|| seg.strip_suffix('\n'))
                .unwrap_or(seg);
            let indent_len = no_nl
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            let after = &no_nl[indent_len..];
            let marker_len = if after.starts_with("- ") {
                Some(2usize)
            } else {
                let stars = after.bytes().take_while(|&b| b == b'*').count();
                (stars > 0 && after.as_bytes().get(stars) == Some(&b' ')).then_some(stars + 1)
            };
            if let Some(mlen) = marker_len {
                if cur_bullet == block_idx {
                    let body_start = offset + indent_len + mlen;
                    let rest = &after[mlen..];
                    let candidates = [
                        "CANCELLED",
                        "CANCELED",
                        "WAITING",
                        "DOING",
                        "LATER",
                        "TODO",
                        "DONE",
                        "NOW",
                    ];
                    for kw in candidates {
                        if let Some(tail) = rest.strip_prefix(kw)
                            && (tail.is_empty() || tail.starts_with(' ') || tail.starts_with('\t'))
                        {
                            let next = match (kw, later_now) {
                                ("LATER", _) => "NOW",
                                ("NOW", _) | ("DOING", _) => "DONE",
                                ("DONE", true) | ("CANCELLED" | "CANCELED", true) => "LATER",
                                ("DONE", false) | ("CANCELLED" | "CANCELED", false) => "TODO",
                                ("TODO", _) | ("WAITING", _) => "DOING",
                                _ => "TODO",
                            };
                            return Some((body_start, body_start + kw.len(), next.to_owned()));
                        }
                    }
                    let prefix = if later_now { "LATER " } else { "TODO " };
                    return Some((body_start, body_start, prefix.to_owned()));
                }
                cur_bullet += 1;
            }
            offset += seg.len();
        }
        None
    }

    fn old_apply(src: &str, idx: usize, later_now: bool) -> Option<String> {
        let (start, end, rep) = reference_old_toggle(src, idx, later_now)?;
        let mut out = src.to_owned();
        out.replace_range(start..end, &rep);
        Some(out)
    }

    fn new_apply(src: &str, idx: usize, later_now: bool) -> Option<String> {
        let op = compute_cli_toggle_task_op(src, idx, later_now)?;
        let mut out = src.to_owned();
        out.replace_range(
            op.start_byte as usize..op.end_byte as usize,
            &op.replacement,
        );
        Some(out)
    }

    #[test]
    fn cli_toggle_task_keeps_old_line_choice_and_bytes() {
        // The command must pick the same line and write the same bytes as the
        // earlier command, for every file shape and every index, outside the
        // repeater case. Backtick fences use \u{60}.
        let files: &[&str] = &[
            "",
            "- TODO last",
            "Intro text.\n\n- TODO first\n- TODO second\n",
            "---\ntitle: Plan\n---\n\n- TODO first\n",
            "# Heading\n\n- TODO first\n\nA paragraph.\n\n- TODO second\n",
            "title:: My Page\n- TODO first\n",
            "* TODO head\n** TODO sub\n- TODO dash\n",
            "- TODO parent\n  - TODO child\n  - DOING second child\n",
            "- TODO real\n  \u{60}\u{60}\u{60}\n  - TODO fake\n  \u{60}\u{60}\u{60}\n- TODO after\n",
            "- TODO t\n  | a | b |\n  | - | - |\n- TODO u\n",
            "+ TODO plus\n- TODO dash\n",
            "\t- TODO tabbed\n- TODO flush\n",
            "- TODO a\r\n- TODO b\r\n",
            "\u{feff}- TODO bom\n- TODO second\n",
            "- DOING no_rep\n  not scheduled\n- TODO after\n",
            "- DOING bad\n  SCHEDULED: <2026-13-40 Sat +1m>\n",
            "* TODO org_a\n** TODO org_b\n",
        ];
        for file in files {
            for idx in 0..=8usize {
                for later_now in [false, true] {
                    assert_eq!(
                        new_apply(file, idx, later_now),
                        old_apply(file, idx, later_now),
                        "line choice or bytes changed for {file:?} #{idx} later_now={later_now}"
                    );
                }
            }
        }
    }

    #[test]
    fn cli_toggle_task_advances_repeaters_only_on_done() {
        // Each case steps a task to DONE with a valid repeater on its own line, so
        // the date advances and the marker resets. Each result must differ from the
        // earlier keyword-only edit. Backtick fences use \u{60}.
        let cases: &[(&str, usize, bool, &str)] = &[
            (
                "- DOING water\n  SCHEDULED: <2026-01-31 Sat +1d>\n",
                0,
                false,
                "- TODO water\n  SCHEDULED: <2026-02-01 Sun +1d>\n",
            ),
            (
                "- DOING water\n  SCHEDULED: <2026-01-31 Sat +1w>\n",
                0,
                false,
                "- TODO water\n  SCHEDULED: <2026-02-07 Sat +1w>\n",
            ),
            (
                "- DOING water\n  SCHEDULED: <2026-01-31 Sat +1m>\n",
                0,
                false,
                "- TODO water\n  SCHEDULED: <2026-02-28 Sat +1m>\n",
            ),
            (
                "- DOING leap\n  SCHEDULED: <2024-02-29 Thu +1y>\n",
                0,
                false,
                "- TODO leap\n  SCHEDULED: <2025-02-28 Fri +1y>\n",
            ),
            (
                "- DOING old\n  SCHEDULED: <2024-01-01 Mon ++1w>\n",
                0,
                false,
                "- TODO old\n  SCHEDULED: <2024-01-08 Mon ++1w>\n",
            ),
            (
                "- DOING daily\n  SCHEDULED: <2026-01-31 Sat .+1d>\n",
                0,
                false,
                "- TODO daily\n  SCHEDULED: <2026-02-01 Sun .+1d>\n",
            ),
            (
                "- DOING standup\n  SCHEDULED: <2026-01-31 Sat 09:00 +1m>\n",
                0,
                false,
                "- TODO standup\n  SCHEDULED: <2026-02-28 Sat 09:00 +1m>\n",
            ),
            (
                "- NOW rent\n  DEADLINE: <2026-01-31 Sat +1m>\n",
                0,
                true,
                "- LATER rent\n  DEADLINE: <2026-02-28 Sat +1m>\n",
            ),
            (
                "- NOW Rent DEADLINE: <2026-01-31 Sat +1m>\n",
                0,
                false,
                "- TODO Rent DEADLINE: <2026-02-28 Sat +1m>\n",
            ),
            (
                "- DOING both\n  SCHEDULED: <2026-01-31 Sat +1m>\n  DEADLINE: <2026-01-31 Sat +1m>\n",
                0,
                false,
                "- TODO both\n  SCHEDULED: <2026-02-28 Sat +1m>\n  DEADLINE: <2026-02-28 Sat +1m>\n",
            ),
            (
                "- DOING water\r\n  SCHEDULED: <2026-01-31 Sat +1m>\r\n",
                0,
                false,
                "- TODO water\r\n  SCHEDULED: <2026-02-28 Sat +1m>\r\n",
            ),
            (
                "- DOING water\n  SCHEDULED: <2026-01-31 Sat +1m>",
                0,
                false,
                "- TODO water\n  SCHEDULED: <2026-02-28 Sat +1m>",
            ),
            (
                "- DOING café ☕ plan\n  SCHEDULED: <2026-01-31 Sat +1m>\n",
                0,
                false,
                "- TODO café ☕ plan\n  SCHEDULED: <2026-02-28 Sat +1m>\n",
            ),
            (
                "- DOING parent\n  SCHEDULED: <2026-01-31 Sat +1m>\n  - DOING child\n    SCHEDULED: <2026-02-15 Sun +1w>\n",
                0,
                false,
                "- TODO parent\n  SCHEDULED: <2026-02-28 Sat +1m>\n  - DOING child\n    SCHEDULED: <2026-02-15 Sun +1w>\n",
            ),
            (
                "- DOING parent\n  SCHEDULED: <2026-01-31 Sat +1m>\n  - DOING child\n    SCHEDULED: <2026-02-15 Sun +1w>\n",
                1,
                false,
                "- DOING parent\n  SCHEDULED: <2026-01-31 Sat +1m>\n  - TODO child\n    SCHEDULED: <2026-02-22 Sun +1w>\n",
            ),
            (
                "- DOING first\n  SCHEDULED: <2026-01-31 Sat +1m>\n- DOING second\n  SCHEDULED: <2026-01-31 Sat +1w>\n",
                1,
                false,
                "- DOING first\n  SCHEDULED: <2026-01-31 Sat +1m>\n- TODO second\n  SCHEDULED: <2026-02-07 Sat +1w>\n",
            ),
            (
                "- DOING real\n  \u{60}\u{60}\u{60}\n  - not bullet\n  \u{60}\u{60}\u{60}\n  SCHEDULED: <2026-01-31 Sat +1m>\n- next\n",
                0,
                false,
                "- TODO real\n  \u{60}\u{60}\u{60}\n  - not bullet\n  \u{60}\u{60}\u{60}\n  SCHEDULED: <2026-02-28 Sat +1m>\n- next\n",
            ),
        ];
        for (src, idx, later_now, expect) in cases {
            let got = new_apply(src, *idx, *later_now);
            assert_eq!(
                got.as_deref(),
                Some(*expect),
                "repeater toggle wrong for {src:?} #{idx}"
            );
            assert_ne!(
                got,
                old_apply(src, *idx, *later_now),
                "fix did not change bytes for {src:?} #{idx}"
            );
        }
    }

    #[test]
    fn build_cli_rename_page_req_reads_titles_without_panic_on_non_ascii() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-rename-utf8-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        // File name, page text, expected title.
        let cases: &[(&str, &str, &str)] = &[
            ("src.md", "# 2026年の計画\n- b\n", "src"),
            ("src.md", "- déjà vu café\n", "src"),
            ("src.md", "abcdef😀xyz\n", "src"),
            ("src.md", "title:: Keep\n- b\n", "Keep"),
            ("src.md", "TITLE:: Keep\n- b\n", "Keep"),
            ("src.org", "*あいうえお\n", "src"),
            ("src.org", "#+title: Keep\n* b\n", "Keep"),
        ];
        for (name, body, want_title) in cases {
            let rel = format!("pages/{name}");
            std::fs::write(dir.join(&rel), body).unwrap_or_else(|e| panic!("write {name}: {e}"));
            let req = build_cli_rename_page_req(&dir, &rel, "Renamed")
                .unwrap_or_else(|e| panic!("rename req for {body:?}: {e}"));
            assert_eq!(req.old_title, *want_title, "old_title for {body:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_cli_rename_page_req_handles_md_org_namespaces_and_guards() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-rename-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::write(dir.join("pages/old.md"), "title:: Old Page\n- Item\n");
        let _ = std::fs::write(dir.join("pages/old.org"), "#+TITLE: Old Org\n* Item\n");

        let md_req = build_cli_rename_page_req(&dir, "pages/old.md", "Project/Spec")
            .unwrap_or_else(|e| panic!("md rename req: {e}"));
        assert_eq!(md_req.old_title, "Old Page");
        assert_eq!(md_req.new_rel_path, "pages/project___spec.md");

        let org_req = build_cli_rename_page_req(&dir, "pages/old.org", "New Org")
            .unwrap_or_else(|e| panic!("org rename req: {e}"));
        assert_eq!(org_req.old_title, "Old Org");
        assert_eq!(org_req.new_rel_path, "pages/new org.org");

        assert!(build_cli_rename_page_req(&dir, "journals/2026_12_29.md", "New").is_err());
        assert!(
            build_cli_rename_page_req(
                &dir,
                "pages/old.md",
                "ghp_123456789012345678901234567890123456"
            )
            .is_err()
        );
        for bad_title in [
            "ghp_\u{200B}123456789012345678901234567890123456",
            "New\u{202E}Title",
            "Bad]] [[Inject",
            "A][B",
            "Back`tick",
            "-leading",
        ] {
            assert!(
                build_cli_rename_page_req(&dir, "pages/old.md", bad_title).is_err(),
                "expected error for title {bad_title:?}"
            );
        }
        let bad_path_err = build_cli_rename_page_req(&dir, "../escape.md", "Safe")
            .err()
            .unwrap_or_default();
        assert!(!bad_path_err.is_empty() && !bad_path_err.contains("escape"));
        #[cfg(unix)]
        {
            let sym_src = dir.join("pages/sym.md");
            std::os::unix::fs::symlink(dir.join("pages/old.md"), &sym_src)
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(build_cli_rename_page_req(&dir, "pages/sym.md", "Safe").is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_plan_and_property_ops_handle_md_org_and_guards() {
        let apply = |src: &str, op: OutlinerPatchOp| {
            let mut out = src.to_owned();
            out.replace_range(
                op.start_byte as usize..op.end_byte as usize,
                &op.replacement,
            );
            out
        };
        let md = "- TODO Ship CLI\n";
        assert!(compute_cli_plan_op(md, false, 0, false, Some("2026-02-30"), None).is_err());
        let op = compute_cli_plan_op(md, false, 0, false, Some("2026-12-30"), Some("+1w"))
            .unwrap_or_else(|e| panic!("plan op: {e}"));
        let s1 = apply(md, op);
        assert_eq!(s1, "- TODO Ship CLI\n  SCHEDULED: <2026-12-30 Wed +1w>\n");
        let clr = compute_cli_plan_op(&s1, false, 0, false, None, None)
            .unwrap_or_else(|e| panic!("plan clear: {e}"));
        assert_eq!(apply(&s1, clr), md);

        assert!(
            compute_cli_property_op(
                md,
                false,
                0,
                "secret",
                Some("ghp_123456789012345678901234567890123456")
            )
            .is_err()
        );
        let p1 = compute_cli_property_op(md, false, 0, "owner", Some("sarvex"))
            .unwrap_or_else(|e| panic!("prop set: {e}"));
        let pm = apply(md, p1);
        assert_eq!(pm, "- TODO Ship CLI\n  owner:: sarvex\n");
        let p2 = compute_cli_property_op(&pm, false, 0, "owner", None)
            .unwrap_or_else(|e| panic!("prop del: {e}"));
        assert_eq!(apply(&pm, p2), md);

        let org = "* TODO Org item\n";
        let op1 = compute_cli_property_op(org, true, 0, "effort", Some("2h"))
            .unwrap_or_else(|e| panic!("org prop set: {e}"));
        let om = apply(org, op1);
        assert_eq!(om, "* TODO Org item\n:PROPERTIES:\n:effort: 2h\n:END:\n");
        let op2 = compute_cli_property_op(&om, true, 0, "effort", None)
            .unwrap_or_else(|e| panic!("org prop del: {e}"));
        assert!(!apply(&om, op2).contains(":effort:"));
    }

    #[test]
    fn cli_notes_settings_get_and_set_persist_and_reject_invalid_values() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-settings-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        let _ = std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\nfavorites = [\"arch\"]\n",
        );
        assert!(update_cli_vault_settings(&dir, Some("rst"), None, None, None, None).is_err());
        assert!(update_cli_vault_settings(&dir, Some("\norg"), None, None, None, None).is_err());
        assert!(update_cli_vault_settings(&dir, None, Some("now\t"), None, None, None).is_err());
        let split_secret = format!(
            "{}{}\u{200b}{}",
            "ghp", "_", "123456789012345678901234567890123456"
        );
        for bad_home in [
            "ghp_123456789012345678901234567890123456",
            split_secret.as_str(),
            "Home\", evil = \"1",
            "Home#comment",
            "Home\u{202e}",
        ] {
            assert!(
                update_cli_vault_settings(&dir, None, None, Some(Some(bad_home)), None, None)
                    .is_err(),
                "expected rejection for home={bad_home:?}"
            );
        }
        for bad_dir in ["CON", "nul", "\npages", "pages\u{200b}"] {
            assert!(
                update_cli_vault_settings(&dir, None, None, None, Some(bad_dir), None).is_err()
            );
            assert!(
                update_cli_vault_settings(&dir, None, None, None, None, Some(bad_dir)).is_err()
            );
        }
        assert!(
            update_cli_vault_settings(&dir, None, None, None, Some("notes"), Some("Notes"))
                .is_err()
        );
        assert!(update_cli_vault_settings(&dir, None, None, None, Some("journals"), None).is_err());
        let rc = cmd_notes(
            NotesAction::Settings {
                action: NotesSettingsCliAction::Set {
                    format: Some("org".to_owned()),
                    workflow: Some("now".to_owned()),
                    home: Some("Home".to_owned()),
                    clear_home: false,
                    pages_dir: Some("notes".to_owned()),
                    journals_dir: Some("daily".to_owned()),
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cli settings set: {e}"));
        assert_eq!(rc, ExitCode::SUCCESS);
        let s = read_cli_vault_settings(&dir);
        assert!(s.is_org);
        assert!(s.preferred_workflow_later);
        assert_eq!(s.default_home.as_deref(), Some("Home"));
        assert_eq!(s.pages_dir, "notes");
        assert_eq!(s.journals_dir, "daily");
        assert_eq!(s.favorites, vec!["arch".to_owned()]);
        let get_rc = cmd_notes(
            NotesAction::Settings {
                action: NotesSettingsCliAction::Get {
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cli settings get: {e}"));
        assert_eq!(get_rc, ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_page_prop_upserts_deletes_and_blocks_secrets_for_md_and_org() {
        let apply = |src: &str, op: OutlinerPatchOp| {
            let mut out = src.to_owned();
            out.replace_range(
                op.start_byte as usize..op.end_byte as usize,
                &op.replacement,
            );
            out
        };
        let md = "- Body\n";
        assert!(
            compute_cli_page_property_op(
                md,
                false,
                "tok",
                Some("ghp_123456789012345678901234567890123456")
            )
            .is_err()
        );
        // BiDi/zero-width-split secrets, ANSI escapes, and pre-trim control chars fail closed.
        assert!(
            compute_cli_page_property_op(
                md,
                false,
                "tok",
                Some("ghp_\u{200b}123456789012345678901234567890123456")
            )
            .is_err()
        );
        assert!(compute_cli_page_property_op(md, false, "alias", Some("\x1b[31mred")).is_err());
        assert!(compute_cli_page_property_op(md, false, "alias\x07", Some("ok")).is_err());
        let op1 = compute_cli_page_property_op(md, false, "alias", Some("mvp"))
            .unwrap_or_else(|e| panic!("md upsert: {e}"));
        let md1 = apply(md, op1);
        assert_eq!(md1, "alias:: mvp\n- Body\n");
        let op2 = compute_cli_page_property_op(&md1, false, "alias", None)
            .unwrap_or_else(|e| panic!("md delete: {e}"));
        assert_eq!(apply(&md1, op2), md);

        let org = "* Heading\n";
        let oo1 = compute_cli_page_property_op(org, true, "tags", Some("rust, math"))
            .unwrap_or_else(|e| panic!("org tags: {e}"));
        let org1 = apply(org, oo1);
        assert_eq!(org1, "#+FILETAGS: :rust:math:\n* Heading\n");
        let oo2 = compute_cli_page_property_op(&org1, true, "icon", Some("sigma"))
            .unwrap_or_else(|e| panic!("org icon: {e}"));
        let org2 = apply(&org1, oo2);
        assert_eq!(org2, "#+FILETAGS: :rust:math:\n#+ICON: sigma\n* Heading\n");
        let oo3 = compute_cli_page_property_op(&org2, true, "icon", None)
            .unwrap_or_else(|e| panic!("org del: {e}"));
        assert_eq!(apply(&org2, oo3), org1);
    }

    #[test]
    fn build_cli_delete_page_req_validates_md_org_journals_and_confirm() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-delete-req-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::create_dir_all(dir.join("journals"));
        let _ = std::fs::write(dir.join("pages/note.md"), "title:: Note\n- Body\n");
        let _ = std::fs::write(dir.join("journals/2026_12_29.md"), "- Day\n");

        assert!(build_cli_delete_page_req(&dir, "journals/2026_12_29.md", "2026_12_29").is_err());
        assert!(build_cli_delete_page_req(&dir, "pages/note.txt", "Note").is_err());
        assert!(build_cli_delete_page_req(&dir, "pages/note.md", "").is_err());
        let req = build_cli_delete_page_req(&dir, "pages/note.md", "Note")
            .unwrap_or_else(|e| panic!("cli delete req: {e}"));
        assert_eq!(req.rel_path, "pages/note.md");
        assert_eq!(req.confirm_title, "Note");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_notes_macros_list_set_clear_and_block_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-macros-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        assert!(upsert_cli_vault_macro(&dir, "video", Some("$1")).is_err());
        assert!(upsert_cli_vault_macro(&dir, "bad", Some("<script>alert(1)</script>")).is_err());
        assert!(
            upsert_cli_vault_macro(
                &dir,
                "leak",
                Some("ghp_123456789012345678901234567890123456")
            )
            .is_err()
        );
        let saved = upsert_cli_vault_macro(&dir, "badge", Some("[$1] $2"))
            .unwrap_or_else(|e| panic!("cli upsert macro: {e}"));
        assert_eq!(saved.get("badge").map(String::as_str), Some("[$1] $2"));
        assert_eq!(
            read_cli_vault_macros(&dir).get("badge").map(String::as_str),
            Some("[$1] $2")
        );
        let cleared = upsert_cli_vault_macro(&dir, "badge", None)
            .unwrap_or_else(|e| panic!("cli clear macro: {e}"));
        assert!(cleared.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_notes_assets_lists_valid_rasters_and_skips_svg_spoofs_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-assets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let assets = dir.join("assets");
        let _ = std::fs::create_dir_all(&assets);
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let _ = std::fs::write(assets.join("diagram.png"), png);
        let _ = std::fs::write(assets.join("evil.svg"), b"<svg></svg>");
        let _ = std::fs::write(assets.join("spoof.png"), b"<svg></svg>");
        #[cfg(unix)]
        {
            let outside = dir.join("outside.png");
            let _ = std::fs::write(&outside, png);
            let _ = std::os::unix::fs::symlink(&outside, assets.join("link.png"));
        }
        let listed = list_cli_vault_assets(&dir).unwrap_or_else(|e| panic!("list assets: {e}"));
        assert_eq!(listed, vec![("diagram.png".to_owned(), png.len() as u64)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_insert_block_op_handles_md_org_child_sibling_and_guards() {
        let md = "- Root\n  - Child\n- Sibling\n";
        assert!(
            compute_cli_insert_block_op(
                md,
                false,
                0,
                true,
                "ghp_123456789012345678901234567890123456"
            )
            .is_err()
        );
        assert!(compute_cli_insert_block_op(md, false, 0, true, "bad\nline").is_err());
        assert!(compute_cli_insert_block_op(md, false, 99, true, "ok").is_err());
        let op = compute_cli_insert_block_op(md, false, 0, true, "Added")
            .unwrap_or_else(|e| panic!("md child op: {e}"));
        let mut md_out = md.to_owned();
        md_out.replace_range(
            op.start_byte as usize..op.end_byte as usize,
            &op.replacement,
        );
        assert_eq!(md_out, "- Root\n  - Child\n  - Added\n- Sibling\n");

        let org = "* Root\n** Child\n* Sibling\n";
        let oo = compute_cli_insert_block_op(org, true, 0, true, "Added")
            .unwrap_or_else(|e| panic!("org child op: {e}"));
        let mut org_out = org.to_owned();
        org_out.replace_range(
            oo.start_byte as usize..oo.end_byte as usize,
            &oo.replacement,
        );
        assert_eq!(org_out, "* Root\n** Child\n** Added\n* Sibling\n");
    }

    #[test]
    fn cli_export_clean_note_strips_drawers_supports_zoom_and_blocks_secrets() {
        let md = "title:: CLI Export\n- **Parent**\n  id:: 11111111-2222-3333-4444-555555555555\n  collapsed:: true\n  :LOGBOOK:\n  CLOCK: [2026-12-30 Wed 10:00:00]--[2026-12-30 Wed 10:15:00] => 00:15:00\n  :END:\n  - Child\n- Sibling\n";
        assert!(
            export_cli_clean_note(
                "- ghp_123456789012345678901234567890123456\n",
                false,
                None,
                false
            )
            .is_err()
        );
        assert!(export_cli_clean_note(md, false, Some(99), false).is_err());
        let zoomed = export_cli_clean_note(md, false, Some(0), true)
            .unwrap_or_else(|e| panic!("cli export: {e}"));
        assert!(zoomed.contains("- Parent\n"));
        assert!(zoomed.contains("  - Child\n"));
        assert!(!zoomed.contains("id::"));
        assert!(!zoomed.contains(":LOGBOOK:"));
        assert!(!zoomed.contains("Sibling"));

        let org = "* Code\n:PROPERTIES:\n:ID: abc\n:END:\n#+BEGIN_SRC rust\nfn f() {}\n#+END_SRC\n";
        let org_md = export_cli_clean_note(org, true, None, false)
            .unwrap_or_else(|e| panic!("cli org export: {e}"));
        assert!(org_md.contains("```rust\n"));
        assert!(org_md.contains("fn f() {}\n"));
        assert!(!org_md.contains(":PROPERTIES:"));
    }

    #[test]
    fn cli_transclude_resolves_block_and_page_embeds_blocks_cycles_and_redacts_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-transclude-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(
            pages.join("tgt.md"),
            "alias:: c-alias\n- CliShared\n  id:: c-1\n  - CliChild\n",
        );
        let _ = std::fs::write(pages.join("cyc.md"), "- Loop ((c-cyc))\n  id:: c-cyc\n");
        let _ = std::fs::write(
            pages.join("sec.md"),
            "- ghp_123456789012345678901234567890123456\n  id:: c-sec\n",
        );
        let _ = std::fs::write(
            pages.join("host.md"),
            "- Ref ((c-1))\n- Emb {{embed ((c-1))}}\n- Page {{embed [[c-alias]]}}\n- Cyc ((c-cyc))\n- Sec ((c-sec))\n",
        );
        let resolved = resolve_cli_vault_transclusions(&dir, "pages/host.md", 4)
            .unwrap_or_else(|e| panic!("cli transclude: {e}"));
        assert_eq!(
            resolved.get("((c-1))").map(|e| e.text.as_str()),
            Some("CliShared")
        );
        assert!(
            resolved
                .get("embed:((c-1))")
                .is_some_and(|e| e.text.contains("CliShared") && e.text.contains("CliChild"))
        );
        assert!(
            resolved
                .get("[[c-alias]]")
                .is_some_and(|e| e.rel_path == "pages/tgt.md" && e.text.contains("CliShared"))
        );
        assert!(
            resolved
                .get("((c-cyc))")
                .is_some_and(|e| e.text.contains("Cycle or depth limit"))
        );
        assert!(resolved.get("((c-sec))").is_some_and(|e| {
            e.secret_redacted && e.text == "[Secret content redacted]" && !e.text.contains("ghp_")
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_query_table_sorts_filters_columns_and_escapes_pipes() {
        let rows = vec![
            srx_proto::GraphQueryRow {
                slug: "beta".to_owned(),
                rel_path: "pages/beta.md".to_owned(),
                ord: 1,
                body_redacted: "Beta | pipe".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: Some(2),
                due_ns: None,
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
            srx_proto::GraphQueryRow {
                slug: "alpha".to_owned(),
                rel_path: "pages/alpha.md".to_owned(),
                ord: 0,
                body_redacted: "Alpha task".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: Some(1),
                due_ns: Some(1_798_588_800_000_000_000),
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
        ];
        assert!(format_cli_query_table(&rows, Some("bogus"), false, None).is_err());
        let md = format_cli_query_table(
            &rows,
            Some("priority"),
            false,
            Some("page,priority,due,block"),
        )
        .unwrap_or_else(|e| panic!("cli query table: {e}"));
        assert!(md.contains("| Page | Priority | Due | Block |\n"));
        assert!(md.contains("2026-12-30"));
        assert!(md.contains("Beta \\| pipe"));
        let a_pos = md.find("| alpha |").unwrap_or(usize::MAX);
        let b_pos = md.find("| beta |").unwrap_or(0);
        assert!(a_pos < b_pos);
    }

    #[test]
    fn cli_aliases_resolve_and_find_unlinked_mentions_skipping_secrets_and_code() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-aliases-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("canon.md"), "alias:: cli-alias\n- Canon\n");
        let _ = std::fs::write(
            pages.join("note.md"),
            "- Mention cli-alias here\n- Skip `cli-alias` and [[cli-alias]]\n",
        );
        let _ = std::fs::write(
            pages.join("sec.md"),
            "- cli-alias ghp_123456789012345678901234567890123456\n",
        );
        assert_eq!(
            resolve_cli_vault_alias(&dir, "CLI-ALIAS"),
            Some("pages/canon.md".to_owned())
        );
        let hits = find_cli_unlinked_alias_mentions(&dir, "cli-alias")
            .unwrap_or_else(|e| panic!("cli aliases unlinked: {e}"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].src_rel_path, "pages/note.md");
        assert_eq!(hits[0].alias, "cli-alias");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_namespace_hierarchy_handles_triple_underscore_nested_org_and_excludes_journals() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-ns-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join("pages/arch/net"));
        let _ = std::fs::create_dir_all(dir.join("journals"));
        let _ = std::fs::write(dir.join("pages/arch.md"), "- ArchRoot\n");
        let _ = std::fs::write(dir.join("pages/arch___net.md"), "- ArchNet\n");
        let _ = std::fs::write(dir.join("pages/arch/net/quic.org"), "* ArchQuic\n");
        let _ = std::fs::write(dir.join("pages/arch___net___tls.md"), "- ArchTls\n");
        let _ = std::fs::write(dir.join("journals/2027_01_01.md"), "- Journal\n");
        let h = cli_collect_namespace_hierarchy(&dir, "arch");
        assert_eq!(h.prefix, "arch");
        assert_eq!(h.breadcrumbs.len(), 1);
        assert_eq!(h.children.len(), 3);
        assert_eq!(h.children[0].slug, "arch/net");
        assert!(h.children[0].direct_child);
        assert_eq!(h.children[1].slug, "arch/net/quic");
        assert!(!h.children[1].direct_child);
        assert_eq!(h.children[2].slug, "arch/net/tls");
        let text = cli_format_namespace_hierarchy(&h);
        assert!(text.contains("- arch/net (pages/arch___net.md)"));
        assert!(text.contains("  - arch/net/quic (pages/arch/net/quic.org)"));
        assert!(!text.contains("2027_01_01"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_journal_list_sorts_descending_and_redacts_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-jlist-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let jdir = dir.join("journals");
        let _ = std::fs::create_dir_all(&jdir);
        let tok = format!("{}{}", "sk_live_", "123456789012345678901234567890");
        let _ = std::fs::write(jdir.join("2027_01_01.md"), "- Day one\n");
        let _ = std::fs::write(jdir.join("2027_01_03.md"), format!("- Secret {tok}\n"));
        let _ = std::fs::write(jdir.join("2027_01_02.md"), "- Day two\n");
        let _ = std::fs::write(jdir.join("notes.md"), "- Not dated\n");

        let list = collect_cli_journal_list(&dir, "journals", 14);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].0, "2027_01_03");
        assert_eq!(list[0].2, "[redacted secret]");
        assert_eq!(list[1].0, "2027_01_02");
        assert_eq!(list[1].2, "Day two");
        assert_eq!(list[2].0, "2027_01_01");
        let limited = collect_cli_journal_list(&dir, "journals", 2);
        assert_eq!(limited.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
