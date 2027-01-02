//! Ratatui Outliner view (`< 30 MiB` RSS, `design/outliner.md` Wave 2B).
//!
//! Renders side-by-side `BlockStack` and 1–2 hop neighbor explorer on `>= 100` cols,
//! or a centered modal overlay at narrower widths (`80x24`).

use crate::app::TuiApp;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use srx_editor::TextEdit;
use srx_editor::outliner::{
    BlockPreview, BlockTree, CleanExportFormat, DocumentGrammar, InlineSpan, block_ancestor_chain,
    cycle_priority_edit, delete_subtree_edit, export_clean_outliner, extract_templates,
    indent_block_edit, indent_subtree_edit, insert_child_block_edit, insert_sibling_block_edit,
    live_preview_for_block, merge_with_previous_block_edit, move_subtree_down_edit,
    move_subtree_up_edit, normalize_page_slug, outdent_block_edit, outdent_subtree_edit,
    parse_outliner, split_block_edit, subtree_end_idx, toggle_task_with_workflow_edit,
};
use srx_editor::{ByteOffset, RopeBuffer, compute_streamed_blake3};
use srx_icons::theme::OutputCapability;
use srx_kit::{BlockStackRef, BlockStackState, NeighborTreeModel};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    GraphBacklinkHit, GraphPageSummary, GraphQueryRow, OutlinerPatchFileReq, OutlinerPatchOp,
    is_invisible_or_control,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum terminal width for the side-by-side `BlockStack` + neighbors sidebar.
pub const TUI_OUTLINER_SIDEBAR_MIN_COLS: u16 = 100;
/// Maximum undo/redo snapshots retained for TUI outliner edits.
pub const MAX_TUI_OUTLINER_UNDO: usize = 64;
/// Maximum vault note file size loaded into the TUI outliner (`600 KiB`).
pub const MAX_TUI_OUTLINER_FILE_BYTES: u64 = 600 * 1024;

/// Strips ANSI escape sequences, control characters, and BiDi/invisible code points.
pub fn scrub_tui_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_invisible_or_control(ch) || ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

fn hash_text_blake3(text: &str) -> [u8; 32] {
    compute_streamed_blake3(&RopeBuffer::from_str(text))
}

pub(crate) struct TuiVaultSettings {
    pub pages_dir: String,
    pub journals_dir: String,
    pub preferred_format: String,
    pub preferred_workflow_later: bool,
    pub favorites: Vec<String>,
    pub default_home: Option<String>,
    pub macros: BTreeMap<String, String>,
}

impl Default for TuiVaultSettings {
    fn default() -> Self {
        Self {
            pages_dir: "pages".to_owned(),
            journals_dir: "journals".to_owned(),
            preferred_format: "markdown".to_owned(),
            preferred_workflow_later: false,
            favorites: Vec::new(),
            default_home: None,
            macros: BTreeMap::new(),
        }
    }
}

fn sanitize_overlay_page_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let Some(inner) = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in inner.split(',') {
        if let Some(clean) = sanitize_overlay_page_name(item)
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

pub(crate) fn read_configured_vault_settings(vault_root: Option<&Path>) -> TuiVaultSettings {
    let mut settings = TuiVaultSettings::default();
    let Some(root) = vault_root else {
        return settings;
    };
    let overlay_path = root.join(".srx").join("logseq.toml");
    let Ok(bytes) = srx_sys::read_regular_file_capped(&overlay_path, 64 * 1024, "outliner config")
    else {
        return settings;
    };
    let Ok(text) = String::from_utf8(bytes) else {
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
            settings.favorites = parse_toml_string_array(v);
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty()
            || val.contains("..")
            || val.contains('\\')
            || val.chars().any(char::is_control)
        {
            continue;
        }
        match key {
            "pages_directory" => settings.pages_dir = val.trim_matches('/').to_owned(),
            "journals_directory" => settings.journals_dir = val.trim_matches('/').to_owned(),
            "preferred_format" => settings.preferred_format = val.to_ascii_lowercase(),
            "preferred_workflow" => {
                let wf = val.to_ascii_lowercase();
                settings.preferred_workflow_later = matches!(wf.as_str(), "now" | "later");
            }
            "default_home" => settings.default_home = sanitize_overlay_page_name(val),
            _ => {}
        }
    }
    settings.macros = srx_editor::outliner::parse_outliner_macros_toml(&text);
    settings
}

fn unix_days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_ymd_from_unix_secs(secs: i64) -> (i32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u32, d as u32)
}

/// Returns the civil `(year, month, day)` of the local calendar day at `now_secs`.
///
/// `tz_offset_secs` is the local UTC offset at that instant, east of UTC positive.
/// The result is the day a user reads on their own clock, not the UTC day.
fn local_today_ymd(now_secs: i64, tz_offset_secs: i64) -> (i32, u32, u32) {
    civil_ymd_from_unix_secs(now_secs.saturating_add(tz_offset_secs))
}

fn page_slug_from_rel_path(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file
        .strip_suffix(".md")
        .or_else(|| file.strip_suffix(".org"))
        .unwrap_or(file);
    normalize_page_slug(stem).unwrap_or_else(|_| stem.to_ascii_lowercase())
}

/// Active sub-view shown inside the `srx-tui` outliner surface (`v0.4.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiOutlinerViewMode {
    #[default]
    Outliner,
    Journals,
    Pages,
    Srs,
    Graph,
}

/// One reversible outliner snapshot: document text plus fold and zoom view state.
#[derive(Debug, Clone)]
pub struct OutlinerUndoEntry {
    pub text: String,
    pub collapsed: BTreeSet<usize>,
    pub zoomed_block: Option<usize>,
}

/// Interactive state for the `srx-tui` peer Outliner surface.
///
/// Starts dormant (`active: false`) so cold start allocates no graph worker resources.
pub struct TuiOutlinerState {
    pub active: bool,
    pub view_mode: TuiOutlinerViewMode,
    pub vault_root: Option<PathBuf>,
    pub active_slug: String,
    pub active_rel_path: String,
    pub source_text: String,
    pub source_blake3: [u8; 32],
    pub persisted_blake3: [u8; 32],
    pub persisted_text_len: u64,
    pub dirty: bool,
    pub editing_mode: bool,
    pub edit_cursor_byte: usize,
    pub undo_stack: Vec<OutlinerUndoEntry>,
    pub redo_stack: Vec<OutlinerUndoEntry>,
    pub zoomed_block: Option<usize>,
    pub include_unlinked: bool,
    pub preferred_workflow_later: bool,
    pub favorites: Vec<String>,
    pub default_home: Option<String>,
    pub macros: BTreeMap<String, String>,
    pub resolved_transclusions: BTreeMap<String, srx_editor::outliner::TransclusionTarget>,
    pub page_list: Vec<GraphPageSummary>,
    pub block_tree: BlockTree,
    pub focused_block: usize,
    pub raw_mode: bool,
    pub collapsed: BTreeSet<usize>,
    pub block_stack: BlockStackState,
    pub block_stack_modal_open: bool,
    pub neighbors: Option<NeighborTreeModel>,
    pub backlinks: Vec<GraphBacklinkHit>,
    pub srs_due_total: u64,
    pub srs_cards: Vec<srx_proto::SrsCardEntry>,
    pub selected_srs_idx: usize,
    pub srs_answer_revealed: bool,
    pub graph_layout: Option<srx_proto::GraphForceLayoutResp>,
    pub graph_selected_idx: usize,
    pub last_query_title: Option<String>,
    pub last_query_rows: Vec<GraphQueryRow>,
    pub query_table_mode: bool,
    pub query_sort_by: Option<srx_editor::outliner::QueryTableColumn>,
    pub query_sort_desc: bool,
    pub query_columns: Vec<srx_editor::outliner::QueryTableColumn>,
    pub history_back: Vec<String>,
    pub history_forward: Vec<String>,
    pub recent_pages: Vec<String>,
    pub completion_idx: usize,
    pub completion_dismissed_at: Option<(usize, usize)>,
    pub pages_selected_idx: usize,
    pub pages_only_favorites: bool,
    pub journals_selected_idx: usize,
    pub status_banner: Option<String>,
}

impl Default for TuiOutlinerState {
    fn default() -> Self {
        let empty_hash = hash_text_blake3("");
        Self {
            active: false,
            view_mode: TuiOutlinerViewMode::Outliner,
            vault_root: None,
            active_slug: String::new(),
            active_rel_path: String::new(),
            source_text: String::new(),
            source_blake3: empty_hash,
            persisted_blake3: empty_hash,
            persisted_text_len: 0,
            dirty: false,
            editing_mode: false,
            edit_cursor_byte: 0,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            zoomed_block: None,
            include_unlinked: false,
            preferred_workflow_later: false,
            favorites: Vec::new(),
            default_home: None,
            macros: BTreeMap::new(),
            resolved_transclusions: BTreeMap::new(),
            page_list: Vec::new(),
            block_tree: parse_outliner("", false, ""),
            focused_block: 0,
            raw_mode: false,
            collapsed: BTreeSet::new(),
            block_stack: BlockStackState::new(),
            block_stack_modal_open: false,
            neighbors: None,
            backlinks: Vec::new(),
            srs_due_total: 0,
            srs_cards: Vec::new(),
            selected_srs_idx: 0,
            srs_answer_revealed: false,
            graph_layout: None,
            graph_selected_idx: 0,
            last_query_title: None,
            last_query_rows: Vec::new(),
            query_table_mode: false,
            query_sort_by: None,
            query_sort_desc: false,
            query_columns: srx_editor::outliner::QueryTableColumn::default_columns(),
            history_back: Vec::new(),
            history_forward: Vec::new(),
            recent_pages: Vec::new(),
            completion_idx: 0,
            completion_dismissed_at: None,
            pages_selected_idx: 0,
            pages_only_favorites: false,
            journals_selected_idx: 0,
            status_banner: None,
        }
    }
}

impl TuiOutlinerState {
    /// Returns `true` only when `root` holds a regular non-symlink vault marker.
    pub fn is_marked_vault(root: &Path) -> bool {
        let srx_marker = root.join(".srx").join("vault.toml");
        let logseq_marker = root.join("logseq").join("config.edn");
        std::fs::symlink_metadata(&srx_marker).is_ok_and(|m| m.file_type().is_file())
            || std::fs::symlink_metadata(&logseq_marker).is_ok_and(|m| m.file_type().is_file())
    }

    /// Syncs `preferred_workflow_later`, `favorites`, and `default_home` from `<vault_root>/.srx/logseq.toml`.
    pub fn sync_vault_settings(&mut self, vault_root: &Path) {
        let settings = read_configured_vault_settings(Some(vault_root));
        self.preferred_workflow_later = settings.preferred_workflow_later;
        self.favorites = settings.favorites;
        self.default_home = settings.default_home;
        self.macros = settings.macros;
    }

    /// Parses `YYYY_MM_DD` or `YYYY-MM-DD` from a journal relative path stem.
    pub fn parse_journal_ymd(rel_path: &str) -> Option<(i32, u32, u32)> {
        let file = rel_path.rsplit('/').next()?;
        let stem = file
            .strip_suffix(".md")
            .or_else(|| file.strip_suffix(".org"))?;
        let bytes = stem.as_bytes();
        if bytes.len() != 10 {
            return None;
        }
        let sep = bytes[4];
        if (sep != b'_' && sep != b'-') || bytes[7] != sep {
            return None;
        }
        if !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..7].iter().all(u8::is_ascii_digit)
            || !bytes[8..10].iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let y = stem[..4].parse::<i32>().ok()?;
        let m = stem[5..7].parse::<u32>().ok()?;
        let d = stem[8..10].parse::<u32>().ok()?;
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        Some((y, m, d))
    }

    /// Builds a journal path for `(y, m, d)` honoring configured dir and `.org`/`.md` format.
    pub fn journal_rel_path_for_ymd(vault_root: Option<&Path>, y: i32, m: u32, d: u32) -> String {
        let settings = read_configured_vault_settings(vault_root);
        let ext = if settings.preferred_format == "org" {
            "org"
        } else {
            "md"
        };
        format!("{}/{y:04}_{m:02}_{d:02}.{ext}", settings.journals_dir)
    }

    /// Returns a journal path shifted by `delta_days` from the active journal date (or today).
    pub fn journal_rel_path_shifted(&self, vault_root: Option<&Path>, delta_days: i64) -> String {
        let base_days = Self::parse_journal_ymd(&self.active_rel_path)
            .map(|(y, m, d)| unix_days_from_civil(y, m, d))
            .unwrap_or_else(|| {
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|dur| dur.as_secs() as i64)
                    .unwrap_or(0);
                let (y, m, d) =
                    local_today_ymd(secs, srx_sys::timezone::local_offset_secs_at(secs));
                unix_days_from_civil(y, m, d)
            });
        let (y, m, d) = civil_ymd_from_unix_secs(base_days.saturating_add(delta_days) * 86_400);
        Self::journal_rel_path_for_ymd(vault_root, y, m, d)
    }

    /// Returns today's journal relative path (`journals/YYYY_MM_DD.{md|org}` or configured dir).
    pub fn today_journal_rel_path(vault_root: Option<&Path>) -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (y, m, d) = local_today_ymd(secs, srx_sys::timezone::local_offset_secs_at(secs));
        Self::journal_rel_path_for_ymd(vault_root, y, m, d)
    }

    /// Lists safe candidate relative paths for a Logseq page slug (namespaces + journals).
    pub fn slug_to_candidate_rel_paths(slug: &str, vault_root: Option<&Path>) -> Vec<String> {
        let norm = normalize_page_slug(slug).unwrap_or_else(|_| slug.trim().to_ascii_lowercase());
        let settings = read_configured_vault_settings(vault_root);
        let encoded_ns = norm.replace('/', "___");
        let mut out = if settings.preferred_format == "org" {
            vec![
                format!("{}/{encoded_ns}.org", settings.pages_dir),
                format!("{}/{norm}.org", settings.pages_dir),
                format!("{}/{norm}.org", settings.journals_dir),
                format!("{}/{encoded_ns}.md", settings.pages_dir),
                format!("{}/{norm}.md", settings.pages_dir),
                format!("{}/{norm}.md", settings.journals_dir),
            ]
        } else {
            vec![
                format!("{}/{encoded_ns}.md", settings.pages_dir),
                format!("{}/{norm}.md", settings.pages_dir),
                format!("{}/{norm}.md", settings.journals_dir),
                format!("{}/{encoded_ns}.org", settings.pages_dir),
                format!("{}/{norm}.org", settings.pages_dir),
                format!("{}/{norm}.org", settings.journals_dir),
            ]
        };
        out.dedup();
        out
    }

    /// Safely reads a vault-relative regular file (`<= 600 KiB`), refusing symlinks and traversal.
    pub fn safe_read_vault_file(
        vault_root: &Path,
        rel_path: &str,
    ) -> Result<Option<String>, String> {
        if !srx_policy::is_safe_vault_rel_path(rel_path) {
            return Err(format!("unsafe vault relative path: {rel_path}"));
        }
        let mut cur = vault_root.to_path_buf();
        let parts: Vec<&str> = rel_path.split('/').collect();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            cur.push(seg);
            if let Ok(m) = std::fs::symlink_metadata(&cur)
                && (m.file_type().is_symlink() || !m.file_type().is_dir())
            {
                return Err(format!("intermediate directory is not a safe dir: {seg}"));
            }
        }
        let candidate = vault_root.join(rel_path);
        let meta = match std::fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat failed: {e}")),
        };
        if !meta.file_type().is_file() {
            return Err("refusing non-regular file or symlink".to_owned());
        }
        if meta.len() > MAX_TUI_OUTLINER_FILE_BYTES {
            return Err(format!(
                "file exceeds {MAX_TUI_OUTLINER_FILE_BYTES}-byte outliner limit"
            ));
        }
        let bytes = srx_sys::read_regular_file_capped(
            &candidate,
            MAX_TUI_OUTLINER_FILE_BYTES,
            "outliner note",
        )
        .map_err(|e| format!("read failed: {e}"))?;
        let text = String::from_utf8(bytes).map_err(|e| format!("read failed: {e}"))?;
        Ok(Some(text))
    }

    fn parse_into_buffer(&mut self, rel: String, src: String) {
        let slug = page_slug_from_rel_path(&rel);
        let tree = parse_outliner(&rel, true, &src);
        let hash = hash_text_blake3(&src);
        self.active_rel_path = rel;
        self.active_slug = slug;
        self.source_text = src;
        self.source_blake3 = hash;
        self.block_tree = tree;
        self.focused_block = self
            .focused_block
            .min(self.block_tree.blocks.len().saturating_sub(1));
        if let Some(z) = self.zoomed_block
            && z >= self.block_tree.blocks.len()
        {
            self.zoomed_block = None;
        }
    }

    /// Loads a Markdown buffer directly from disk as a clean CAS baseline.
    pub fn load_document_from_disk(
        &mut self,
        rel_path: impl Into<String>,
        text: impl Into<String>,
    ) {
        let rel = rel_path.into();
        let src = text.into();
        self.parse_into_buffer(rel, src);
        self.persisted_blake3 = self.source_blake3;
        self.persisted_text_len = self.source_text.len() as u64;
        self.dirty = false;
        self.editing_mode = false;
        self.edit_cursor_byte = 0;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.zoomed_block = None;
        self.collapsed = srx_editor::outliner::initial_collapsed_indices(&self.block_tree);
        self.reset_completion();
        self.refresh_transclusions();
    }

    /// Resolves secret-safe transclusions for the active document from the local vault.
    pub fn refresh_transclusions(&mut self) {
        self.resolved_transclusions.clear();
        if !srx_editor::outliner::tree_has_transclusions(&self.block_tree) {
            return;
        }
        let mut vault_notes = BTreeMap::new();
        if !self.active_rel_path.is_empty() {
            vault_notes.insert(self.active_rel_path.clone(), self.source_text.clone());
        }
        if let Some(root) = self.vault_root.as_deref() {
            let mut scanned = 0usize;
            for dir_name in ["pages", "journals"] {
                let dir = root.join(dir_name);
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
                    if fmeta.len() > srx_editor::outliner::MAX_OUTLINER_BYTES as u64 {
                        continue;
                    }
                    let rel = format!("{dir_name}/{name}");
                    if vault_notes.contains_key(&rel) {
                        continue;
                    }
                    let Ok(bytes) = srx_sys::read_regular_file_capped(
                        &full,
                        srx_editor::outliner::MAX_OUTLINER_BYTES as u64,
                        "outliner note",
                    ) else {
                        continue;
                    };
                    if bytes.len() > srx_editor::outliner::MAX_OUTLINER_BYTES {
                        continue;
                    }
                    let Ok(text) = String::from_utf8(bytes) else {
                        continue;
                    };
                    vault_notes.insert(rel, text);
                    scanned += 1;
                }
            }
        }
        self.resolved_transclusions = srx_editor::outliner::resolve_vault_transclusions(
            &self.block_tree,
            &self.active_rel_path,
            &vault_notes,
            srx_editor::outliner::MAX_TRANSCLUSION_DEPTH,
            |s| {
                matches!(
                    LinearSecretMatcher::default().scan(s.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                )
            },
        );
    }

    /// Toggles query table display mode and returns the new value.
    pub fn toggle_query_table_mode(&mut self) -> bool {
        self.query_table_mode = !self.query_table_mode;
        self.query_table_mode
    }

    /// Sets the sort column and direction for TUI query table mode.
    pub fn set_query_table_sort(
        &mut self,
        sort_by: Option<srx_editor::outliner::QueryTableColumn>,
        desc: bool,
    ) {
        self.query_sort_by = sort_by;
        self.query_sort_desc = desc;
    }

    /// Sets visible columns for TUI query table mode.
    pub fn set_query_table_columns(&mut self, cols: Vec<srx_editor::outliner::QueryTableColumn>) {
        self.query_columns = if cols.is_empty() {
            srx_editor::outliner::QueryTableColumn::default_columns()
        } else {
            cols.into_iter()
                .take(srx_editor::outliner::MAX_QUERY_TABLE_COLUMNS)
                .collect()
        };
    }

    /// Formats `last_query_rows` as a scrubbed Markdown table.
    pub fn format_last_query_table(&self) -> String {
        let cfg = srx_editor::outliner::QueryTableConfig {
            enabled: true,
            columns: self.query_columns.clone(),
            sort_by: self.query_sort_by,
            sort_desc: self.query_sort_desc,
        };
        let proj = srx_editor::outliner::project_query_table(&self.last_query_rows, &cfg);
        scrub_tui_text(&srx_editor::outliner::format_query_table_markdown(&proj))
    }

    /// Drafts a vault file that does not exist on disk yet.
    ///
    /// The CAS baseline stays the absent file (`blake3("")`, length `0`), so the first
    /// `save_to_daemon` matches the `srxd` view of the file. `starter` is an unsaved
    /// in-memory edit on top of that baseline and is not undoable.
    pub fn draft_new_document(&mut self, rel_path: &str, starter: &str) {
        self.load_document_from_disk(rel_path, "");
        self.parse_into_buffer(rel_path.to_owned(), starter.to_owned());
        self.collapsed = srx_editor::outliner::initial_collapsed_indices(&self.block_tree);
        self.dirty = self.source_blake3 != self.persisted_blake3;
    }

    /// Loads a Markdown buffer into the dual-grammar `BlockTree`.
    pub fn load_document(&mut self, rel_path: impl Into<String>, text: impl Into<String>) {
        let rel = rel_path.into();
        let src = text.into();
        let is_new_file = self.active_rel_path.is_empty() || self.active_rel_path != rel;
        self.parse_into_buffer(rel, src);
        if is_new_file {
            self.persisted_blake3 = self.source_blake3;
            self.persisted_text_len = self.source_text.len() as u64;
            self.dirty = false;
        } else {
            self.dirty = self.source_blake3 != self.persisted_blake3;
        }
    }

    /// Opens a vault-relative file from disk (or creates an empty unsaved buffer if missing).
    pub fn open_page_by_rel_path(
        &mut self,
        vault_root: &Path,
        rel_path: &str,
    ) -> Result<(), String> {
        let text = Self::safe_read_vault_file(vault_root, rel_path)?.unwrap_or_default();
        self.vault_root = Some(vault_root.to_path_buf());
        self.active = true;
        self.view_mode = TuiOutlinerViewMode::Outliner;
        self.load_document_from_disk(rel_path, text);
        self.status_banner = Some(format!("Opened {rel_path}"));
        Ok(())
    }

    /// Resolves a Logseq page slug via `page_list` and safe candidate paths, then opens it.
    pub fn open_slug(&mut self, vault_root: &Path, slug: &str) -> Result<String, String> {
        let (rel, text) = self.resolve_slug(vault_root, slug)?;
        self.open_resolved_page_with_history(vault_root, &rel, text, true);
        Ok(rel)
    }

    /// Resolves a page slug to a vault-relative path and its disk text (`None` if absent).
    fn resolve_slug(
        &self,
        vault_root: &Path,
        slug: &str,
    ) -> Result<(String, Option<String>), String> {
        let norm = normalize_page_slug(slug).unwrap_or_else(|_| slug.trim().to_ascii_lowercase());
        if let Some(hit) = self
            .page_list
            .iter()
            .find(|p| p.slug.eq_ignore_ascii_case(&norm))
            .map(|p| p.rel_path.clone())
        {
            let text = Self::safe_read_vault_file(vault_root, &hit)?;
            return Ok((hit, text));
        }
        let candidates = Self::slug_to_candidate_rel_paths(&norm, Some(vault_root));
        for rel in &candidates {
            if let Some(text) = Self::safe_read_vault_file(vault_root, rel)? {
                return Ok((rel.clone(), Some(text)));
            }
        }
        let notes = Self::read_local_vault_notes_for_aliases(vault_root);
        if let Some(canonical) = srx_editor::outliner::build_vault_alias_index(&notes).get(&norm) {
            let text = Self::safe_read_vault_file(vault_root, canonical)?;
            return Ok((canonical.clone(), text));
        }
        let fallback = candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| format!("pages/{norm}.md"));
        let text = Self::safe_read_vault_file(vault_root, &fallback)?;
        Ok((fallback, text))
    }

    fn read_local_vault_notes_for_aliases(vault_root: &Path) -> BTreeMap<String, String> {
        let mut vault_notes = BTreeMap::new();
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
                if fmeta.file_type().is_symlink()
                    || !fmeta.file_type().is_file()
                    || fmeta.len() > srx_editor::outliner::MAX_OUTLINER_BYTES as u64
                {
                    continue;
                }
                let Ok(bytes) = srx_sys::read_regular_file_capped(
                    &full,
                    srx_editor::outliner::MAX_OUTLINER_BYTES as u64,
                    "outliner note",
                ) else {
                    continue;
                };
                if bytes.len() > srx_editor::outliner::MAX_OUTLINER_BYTES {
                    continue;
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    continue;
                };
                vault_notes.insert(format!("{dir_name}/{name}"), text);
                scanned += 1;
            }
        }
        vault_notes
    }

    /// Returns deduplicated page aliases declared on the active document.
    pub fn active_page_aliases(&self) -> Vec<String> {
        srx_editor::outliner::extract_page_aliases(&self.block_tree)
    }

    /// Finds unlinked plain-word mentions of active page aliases, skipping secret notes.
    pub fn find_unlinked_alias_mentions(&self) -> Vec<srx_editor::outliner::UnlinkedAliasMention> {
        let aliases = self.active_page_aliases();
        if aliases.is_empty() {
            return Vec::new();
        }
        let Some(root) = self.vault_root.as_deref() else {
            return Vec::new();
        };
        let notes = Self::read_local_vault_notes_for_aliases(root);
        srx_editor::outliner::find_unlinked_alias_mentions(
            &notes,
            &self.active_rel_path,
            &aliases,
            |s| {
                matches!(
                    LinearSecretMatcher::default().scan(s.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                )
            },
        )
    }

    fn walk_local_vault_pages_dir(
        abs_dir: &Path,
        rel_dir: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) {
        if depth > 4 || out.len() >= srx_editor::outliner::MAX_NAMESPACE_NODES {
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
            if out.len() >= srx_editor::outliner::MAX_NAMESPACE_NODES {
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
                Self::walk_local_vault_pages_dir(&full, &rel, depth.saturating_add(1), out);
            } else if fmeta.file_type().is_file()
                && (name.ends_with(".md") || name.ends_with(".org"))
            {
                out.push(rel);
            }
        }
    }

    fn list_local_vault_page_rel_paths(vault_root: &Path) -> Vec<String> {
        let settings = read_configured_vault_settings(Some(vault_root));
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
        Self::walk_local_vault_pages_dir(&vault_root.join(pages_dir), pages_dir, 0, &mut out);
        out.sort();
        out
    }

    /// Returns cumulative namespace breadcrumbs for the active document.
    pub fn active_namespace_breadcrumbs(&self) -> Vec<srx_editor::outliner::NamespaceCrumb> {
        let Some(slug) = srx_editor::outliner::namespace_slug_from_rel_path(&self.active_rel_path)
        else {
            return Vec::new();
        };
        srx_editor::outliner::namespace_breadcrumbs(&slug)
    }

    /// Returns namespace hierarchy children for `prefix`, or the active document when `None`.
    pub fn namespace_hierarchy(
        &self,
        prefix: Option<&str>,
    ) -> srx_editor::outliner::NamespaceHierarchy {
        let Some(root) = self.vault_root.as_deref() else {
            return srx_editor::outliner::NamespaceHierarchy::default();
        };
        let target = match prefix {
            Some(p) => p.to_owned(),
            None => srx_editor::outliner::namespace_slug_from_rel_path(&self.active_rel_path)
                .unwrap_or_default(),
        };
        let rel_paths = Self::list_local_vault_page_rel_paths(root);
        srx_editor::outliner::collect_namespace_hierarchy(&target, rel_paths)
    }

    /// Opens the immediate parent namespace page for the active document, if any.
    pub fn open_namespace_parent(&mut self, vault_root: &Path) -> Result<Option<String>, String> {
        let Some(slug) = srx_editor::outliner::namespace_slug_from_rel_path(&self.active_rel_path)
        else {
            return Ok(None);
        };
        let Some(parent) = srx_editor::outliner::parent_namespace_slug(&slug) else {
            return Ok(None);
        };
        self.open_slug(vault_root, &parent).map(Some)
    }

    /// Opens a vault-relative note path if safe (or creates a clean starter buffer if absent).
    pub fn open_rel_path_or_starter(
        &mut self,
        vault_root: &Path,
        rel_path: &str,
    ) -> Result<String, String> {
        let text = Self::safe_read_vault_file(vault_root, rel_path)?;
        self.open_resolved_page_with_history(vault_root, rel_path, text, true);
        Ok(rel_path.to_owned())
    }

    fn record_history_visit(&mut self, next_rel_path: &str, push_back: bool) {
        if push_back && !self.active_rel_path.is_empty() && self.active_rel_path != next_rel_path {
            self.history_back.push(self.active_rel_path.clone());
            if self.history_back.len() > 64 {
                self.history_back.remove(0);
            }
            self.history_forward.clear();
        }
        self.recent_pages
            .retain(|p| !p.eq_ignore_ascii_case(next_rel_path));
        self.recent_pages.insert(0, next_rel_path.to_owned());
        self.recent_pages.truncate(16);
    }

    /// Navigates back to the previous page in TUI history without resetting `history_forward`.
    pub fn go_back(&mut self, vault_root: &Path) -> Result<Option<String>, String> {
        let Some(prev) = self.history_back.pop() else {
            return Ok(None);
        };
        if !self.active_rel_path.is_empty() {
            self.history_forward.push(self.active_rel_path.clone());
            if self.history_forward.len() > 64 {
                self.history_forward.remove(0);
            }
        }
        let text = Self::safe_read_vault_file(vault_root, &prev)?;
        self.open_resolved_page_with_history(vault_root, &prev, text, false);
        Ok(Some(prev))
    }

    /// Navigates forward to the next page in TUI history.
    pub fn go_forward(&mut self, vault_root: &Path) -> Result<Option<String>, String> {
        let Some(next) = self.history_forward.pop() else {
            return Ok(None);
        };
        if !self.active_rel_path.is_empty() {
            self.history_back.push(self.active_rel_path.clone());
            if self.history_back.len() > 64 {
                self.history_back.remove(0);
            }
        }
        let text = Self::safe_read_vault_file(vault_root, &next)?;
        self.open_resolved_page_with_history(vault_root, &next, text, false);
        Ok(Some(next))
    }

    /// Opens a resolved page as a clean CAS baseline (an absent file gives an empty buffer).
    fn open_resolved_page_with_history(
        &mut self,
        vault_root: &Path,
        rel: &str,
        text: Option<String>,
        push_back: bool,
    ) {
        self.record_history_visit(rel, push_back);
        self.vault_root = Some(vault_root.to_path_buf());
        self.active = true;
        self.view_mode = TuiOutlinerViewMode::Outliner;
        self.load_document_from_disk(rel, text.unwrap_or_default());
        self.status_banner = Some(format!("Opened {rel}"));
    }

    /// Saves the current buffer to `srxd` via CAS `CMD_OUTLINER_PATCH_FILE`.
    pub fn save_to_daemon(
        &mut self,
        bridge: &crate::daemon::DaemonBridge,
        vault_root: &Path,
    ) -> Result<bool, String> {
        if self.active_rel_path.is_empty() {
            return Ok(false);
        }
        if matches!(
            LinearSecretMatcher::default().scan(self.source_text.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.status_banner = Some("AUTO-SAVE PAUSED: secret detected".to_owned());
            return Err("secret_detected".to_owned());
        }
        let req = OutlinerPatchFileReq {
            vault_root: vault_root.display().to_string(),
            rel_path: self.active_rel_path.clone(),
            expected_blake3: self.persisted_blake3,
            edits: vec![OutlinerPatchOp {
                start_byte: 0,
                end_byte: self.persisted_text_len,
                replacement: self.source_text.clone(),
            }],
        };
        let resp = bridge.outliner_patch_file(&req)?;
        if resp.conflict {
            let msg = resp
                .diagnostic
                .unwrap_or_else(|| "CAS conflict on disk; reopen note to refresh".to_owned());
            self.status_banner = Some(format!("SAVE CONFLICT: {msg}"));
            return Err(msg);
        }
        if let Some(diag) = resp.diagnostic {
            self.status_banner = Some(format!("SAVE BLOCKED: {diag}"));
            return Err(diag);
        }
        self.persisted_blake3 = resp.new_blake3;
        self.source_blake3 = resp.new_blake3;
        self.persisted_text_len = self.source_text.len() as u64;
        self.dirty = false;
        self.status_banner = Some(format!(
            "Saved {} ({} B)",
            self.active_rel_path, resp.bytes_written
        ));
        Ok(true)
    }

    /// Loads a starter daily journal buffer when opening `/journal` on an empty state.
    /// Loads today's local-dated journal as the default document on a clean CAS baseline.
    ///
    /// The file on disk sets the baseline when present. An absent file drafts an
    /// empty-baseline buffer (`blake3("")`, length `0`), so the first `save_to_daemon`
    /// matches the `srxd` view of the file and does not raise a false `SAVE CONFLICT`.
    /// This mirrors the `/journal today` open path and uses the dated journal name,
    /// not a fixed `journals/today.md`.
    pub fn ensure_default_document(&mut self, vault_root: Option<&Path>) {
        if !self.active_rel_path.is_empty() {
            return;
        }
        let target_rel = Self::today_journal_rel_path(vault_root);
        let starter = if target_rel.ends_with(".org") {
            "* Today\n"
        } else {
            "- Today\n"
        };
        match vault_root {
            Some(root) => {
                self.vault_root = Some(root.to_path_buf());
                match Self::safe_read_vault_file(root, &target_rel) {
                    Ok(Some(text)) => self.load_document_from_disk(&target_rel, text),
                    Ok(None) => self.draft_new_document(&target_rel, starter),
                    Err(err) => {
                        self.draft_new_document(&target_rel, starter);
                        self.status_banner = Some(format!("Default journal read warning: {err}"));
                    }
                }
            }
            None => self.draft_new_document(&target_rel, starter),
        }
    }

    /// Returns visible block indices after applying `zoomed_block` and `collapsed`.
    pub fn visible_block_indices(&self) -> Vec<usize> {
        let (start, end) = match self.zoomed_block {
            Some(z) if z < self.block_tree.blocks.len() => {
                (z, subtree_end_idx(&self.block_tree, z))
            }
            _ => (0, self.block_tree.blocks.len()),
        };
        let mut out = Vec::new();
        let mut hidden_below_depth: Option<u16> = None;
        for idx in start..end {
            let depth = self.block_tree.blocks[idx].depth;
            if let Some(d) = hidden_below_depth {
                if depth > d {
                    continue;
                }
                hidden_below_depth = None;
            }
            out.push(idx);
            if self.collapsed.contains(&idx) {
                hidden_below_depth = Some(depth);
            }
        }
        out
    }

    /// Moves focus one visible block up.
    pub fn move_focus_up(&mut self) {
        self.reset_completion();
        let visible = self.visible_block_indices();
        if let Some(pos) = visible.iter().position(|&i| i == self.focused_block) {
            if pos > 0 {
                self.focused_block = visible[pos - 1];
            }
        } else {
            self.focused_block = self.focused_block.saturating_sub(1);
        }
    }

    /// Moves focus one visible block down.
    pub fn move_focus_down(&mut self) {
        self.reset_completion();
        let visible = self.visible_block_indices();
        if let Some(pos) = visible.iter().position(|&i| i == self.focused_block) {
            if pos + 1 < visible.len() {
                self.focused_block = visible[pos + 1];
            }
        } else if self.focused_block + 1 < self.block_tree.blocks.len() {
            self.focused_block += 1;
        }
    }

    /// Toggles persistent collapse state on the focused block (falling back in memory for prose/secret pause).
    pub fn toggle_collapse(&mut self) {
        if self.focused_block >= self.block_tree.blocks.len() {
            return;
        }
        if let Some(edit) = srx_editor::outliner::toggle_collapsed_property_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
        ) && self.apply_text_edit(edit).is_ok()
        {
            self.collapsed = srx_editor::outliner::initial_collapsed_indices(&self.block_tree);
            return;
        }
        if !self.collapsed.remove(&self.focused_block) {
            self.collapsed.insert(self.focused_block);
        }
    }

    /// Collapses every parent block in the active document and moves focus to block `0`.
    pub fn collapse_all(&mut self) {
        self.collapsed.clear();
        for (idx, blk) in self.block_tree.blocks.iter().enumerate() {
            if self
                .block_tree
                .blocks
                .get(idx + 1)
                .is_some_and(|next| next.depth > blk.depth)
            {
                self.collapsed.insert(idx);
            }
        }
        if !self.block_tree.blocks.is_empty() {
            self.focused_block = 0;
        }
        self.status_banner = Some("Collapsed all blocks".to_owned());
    }

    /// Expands every collapsed block in the active document.
    pub fn expand_all(&mut self) {
        self.collapsed.clear();
        self.status_banner = Some("Expanded all blocks".to_owned());
    }

    /// Returns merged, favorites-first `(slug, rel_path, is_favorite)` entries for the Pages picker.
    pub fn all_pages_catalog(&self) -> Vec<(String, String, bool)> {
        let mut by_slug: BTreeMap<String, (String, String, bool)> = BTreeMap::new();
        for p in &self.page_list {
            let key = p.slug.to_ascii_lowercase();
            let is_fav = self
                .favorites
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&p.slug));
            by_slug.insert(key, (p.slug.clone(), p.rel_path.clone(), is_fav));
        }
        if let Some(root) = self.vault_root.as_deref() {
            for rel in Self::list_local_vault_page_rel_paths(root) {
                let slug = srx_editor::outliner::namespace_slug_from_rel_path(&rel)
                    .unwrap_or_else(|| page_slug_from_rel_path(&rel));
                let key = slug.to_ascii_lowercase();
                if by_slug.contains_key(&key) {
                    continue;
                }
                let is_fav = self.favorites.iter().any(|f| f.eq_ignore_ascii_case(&slug));
                by_slug.insert(key, (slug, rel, is_fav));
            }
        }
        let mut out: Vec<(String, String, bool)> = by_slug
            .into_values()
            .filter(|(_, _, is_fav)| !self.pages_only_favorites || *is_fav)
            .collect();
        out.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
        });
        out
    }

    pub fn select_next_page(&mut self) {
        let len = self.all_pages_catalog().len();
        if len > 0 {
            self.pages_selected_idx = (self.pages_selected_idx + 1).min(len - 1);
        }
    }

    pub fn select_prev_page(&mut self) {
        self.pages_selected_idx = self.pages_selected_idx.saturating_sub(1);
    }

    pub fn selected_page_rel_path(&self) -> Option<String> {
        let list = self.all_pages_catalog();
        if list.is_empty() {
            return None;
        }
        let idx = self.pages_selected_idx.min(list.len() - 1);
        Some(list[idx].1.clone())
    }

    /// Returns up to `limit.min(14)` descending journal `(date_label, rel_path, preview)` entries.
    pub fn recent_journals_stream(&self, limit: usize) -> Vec<(String, String, String)> {
        let cap = limit.min(14);
        let Some(root) = self.vault_root.as_deref() else {
            return Vec::new();
        };
        if cap == 0 {
            return Vec::new();
        }
        let settings = read_configured_vault_settings(Some(root));
        let j_dir_rel = settings.journals_dir.trim_matches('/');
        if j_dir_rel.is_empty() {
            return Vec::new();
        }
        let j_dir = root.join(j_dir_rel);
        if !std::fs::symlink_metadata(&j_dir).is_ok_and(|m| m.file_type().is_dir()) {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(&j_dir) else {
            return Vec::new();
        };
        let mut dated: Vec<((i32, u32, u32), String, String)> = Vec::new();
        for entry in entries.flatten() {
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
            let rel = format!("{j_dir_rel}/{name_str}");
            if let Some(ymd) = Self::parse_journal_ymd(&rel) {
                dated.push((ymd, rel, stem.to_owned()));
            }
        }
        dated.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let matcher = srx_policy::LinearSecretMatcher::default();
        let mut out = Vec::with_capacity(dated.len().min(cap));
        for (_ymd, rel, label) in dated.into_iter().take(cap) {
            let Ok(Some(text)) = Self::safe_read_vault_file(root, &rel) else {
                continue;
            };
            let tree = parse_outliner(&rel, true, &text);
            let mut preview = String::new();
            for blk in &tree.blocks {
                let s = (blk.content_range.start.0 as usize).min(text.len());
                let e = (blk.content_range.end.0 as usize).min(text.len());
                let raw = text
                    .get(s..e)
                    .and_then(|sl| sl.lines().next())
                    .map(str::trim)
                    .unwrap_or("");
                if !raw.is_empty() {
                    preview = if matches!(
                        srx_policy::SecretMatcher::scan(&matcher, raw.as_bytes()),
                        srx_policy::ScrubStatus::SecretFound { .. }
                    ) {
                        "[redacted secret]".to_owned()
                    } else {
                        scrub_tui_text(raw).chars().take(60).collect()
                    };
                    break;
                }
            }
            out.push((label, rel, preview));
        }
        out
    }

    pub fn select_next_journal(&mut self) {
        let len = self.recent_journals_stream(14).len();
        if len > 0 {
            self.journals_selected_idx = (self.journals_selected_idx + 1).min(len - 1);
        }
    }

    pub fn select_prev_journal(&mut self) {
        self.journals_selected_idx = self.journals_selected_idx.saturating_sub(1);
    }

    pub fn selected_journal_rel_path(&self) -> Option<String> {
        let list = self.recent_journals_stream(14);
        if list.is_empty() {
            return None;
        }
        let idx = self.journals_selected_idx.min(list.len() - 1);
        Some(list[idx].1.clone())
    }

    /// Builds a CAS `OutlinerPatchFileReq` wrapping an unlinked mention inside `src_rel_path`.
    pub fn build_link_mention_patch(
        vault_root: &Path,
        src_rel_path: &str,
        block_idx: usize,
        target: &str,
    ) -> Result<OutlinerPatchFileReq, String> {
        let src_text = Self::safe_read_vault_file(vault_root, src_rel_path)?
            .ok_or_else(|| format!("source note not found: {src_rel_path}"))?;
        let digest =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&src_text));
        if matches!(
            srx_policy::SecretMatcher::scan(
                &srx_policy::LinearSecretMatcher::default(),
                src_text.as_bytes(),
            ),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected in source note; mention link blocked".to_owned());
        }
        let tree = srx_editor::outliner::parse_outliner(src_rel_path, true, &src_text);
        let edit = srx_editor::outliner::link_unlinked_mention_in_block_edit(
            &src_text, &tree, block_idx, target,
        )
        .or_else(|| srx_editor::outliner::link_unlinked_mention_edit(&src_text, &tree, target))
        .ok_or_else(|| "no unlinked mention found to link".to_owned())?;
        let start = edit.range.start.0 as usize;
        let end = edit.range.end.0 as usize;
        if start > end
            || end > src_text.len()
            || !src_text.is_char_boundary(start)
            || !src_text.is_char_boundary(end)
        {
            return Err("mention edit range invalid".to_owned());
        }
        let mut next = src_text.clone();
        next.replace_range(start..end, &edit.replacement);
        if matches!(
            srx_policy::SecretMatcher::scan(
                &srx_policy::LinearSecretMatcher::default(),
                next.as_bytes(),
            ),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected after edit; mention link blocked".to_owned());
        }
        Ok(OutlinerPatchFileReq {
            vault_root: vault_root.display().to_string(),
            rel_path: src_rel_path.to_owned(),
            expected_blake3: digest,
            edits: vec![OutlinerPatchOp {
                start_byte: edit.range.start.0,
                end_byte: edit.range.end.0,
                replacement: edit.replacement,
            }],
        })
    }

    /// Builds a CAS `OutlinerRenamePageReq` for the active non-journal page.
    pub fn build_rename_page_req(
        &self,
        new_title: &str,
    ) -> Result<srx_proto::OutlinerRenamePageReq, String> {
        let vault_root = self
            .vault_root
            .as_deref()
            .ok_or_else(|| "no active vault root".to_owned())?;
        let old_rel_path = self.active_rel_path.trim();
        if old_rel_path.is_empty() {
            return Err("no active outliner page".to_owned());
        }
        if old_rel_path.starts_with("journals/") {
            return Err("journal pages cannot be renamed".to_owned());
        }
        let trimmed = new_title.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.contains('\n')
            || trimmed.contains('\r')
        {
            return Err("new page title must be 1..=128 bytes without newlines".to_owned());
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
        let norm_slug = srx_editor::outliner::normalize_page_slug(trimmed)
            .map_err(|_| "invalid new page title or path segment".to_owned())?;
        let settings = read_configured_vault_settings(Some(vault_root));
        let is_org = old_rel_path.ends_with(".org");
        let ext = if is_org { "org" } else { "md" };
        let new_rel_path = format!(
            "{}/{}.{ext}",
            settings.pages_dir.trim_end_matches('/'),
            norm_slug.replace('/', "___")
        );
        if !srx_policy::is_safe_vault_rel_path(&new_rel_path) {
            return Err("unsafe destination page path".to_owned());
        }
        let old_fname = old_rel_path.rsplit('/').next().unwrap_or(old_rel_path);
        let fallback_title = old_fname
            .strip_suffix(".md")
            .or_else(|| old_fname.strip_suffix(".org"))
            .unwrap_or(old_fname)
            .replace("___", "/");
        let old_title = self
            .source_text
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
        Ok(srx_proto::OutlinerRenamePageReq {
            vault_root: vault_root.display().to_string(),
            old_rel_path: old_rel_path.to_owned(),
            new_rel_path,
            old_title,
            new_title: trimmed.to_owned(),
            expected_blake3: self.persisted_blake3,
        })
    }

    /// Builds a CAS `OutlinerDeletePageReq` for the active non-journal page.
    pub fn build_delete_page_req(
        &self,
        confirm_title: &str,
    ) -> Result<srx_proto::OutlinerDeletePageReq, String> {
        let vault_root = self
            .vault_root
            .as_deref()
            .ok_or_else(|| "no active vault root".to_owned())?;
        let rel_path = self.active_rel_path.trim();
        if rel_path.is_empty() {
            return Err("no active outliner page".to_owned());
        }
        let settings = read_configured_vault_settings(Some(vault_root));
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
            return Err("only .md or .org pages can be deleted".to_owned());
        }
        let confirm = confirm_title.trim();
        if confirm.is_empty()
            || confirm.len() > 128
            || confirm.contains('\n')
            || confirm.contains('\r')
            || confirm.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("confirm_title must be 1..=128 clean characters".to_owned());
        }
        Ok(srx_proto::OutlinerDeletePageReq {
            vault_root: vault_root.display().to_string(),
            rel_path: rel_path.to_owned(),
            expected_blake3: self.persisted_blake3,
            confirm_title: confirm.to_owned(),
        })
    }

    /// Ensures the focused block carries an explicit UUID and returns `((uuid))`.
    pub fn ensure_focused_block_uuid(&mut self) -> Result<String, String> {
        let block = self
            .block_tree
            .blocks
            .get(self.focused_block)
            .ok_or_else(|| "no focused block".to_owned())?;
        if let Some(existing) = &block.explicit_uuid {
            return Ok(format!("(({existing}))"));
        }
        let salt_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let uuid = srx_editor::outliner::generate_deterministic_block_uuid(
            &self.active_rel_path,
            self.focused_block,
            salt_ns,
        );
        let edit = srx_editor::outliner::ensure_block_uuid_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            &uuid,
        )
        .ok_or_else(|| "block UUID unavailable on this document".to_owned())?;
        self.apply_text_edit(edit)?;
        Ok(format!("(({uuid}))"))
    }

    /// Starts or stops a `:LOGBOOK:` `CLOCK:` entry on the focused block.
    pub fn toggle_focused_block_clock(&mut self, now_unix_secs: i64) -> Result<bool, String> {
        let edit = srx_editor::outliner::toggle_block_clock_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            now_unix_secs,
        )
        .ok_or_else(|| "clock unavailable on this block".to_owned())?;
        self.apply_text_edit(edit)?;
        Ok(self
            .block_tree
            .blocks
            .get(self.focused_block)
            .is_some_and(|b| {
                srx_editor::outliner::parse_block_logbook(&self.source_text, b)
                    .active_clock_start
                    .is_some()
            }))
    }

    /// Sets, updates, or clears `SCHEDULED:` / `DEADLINE:` planning dates on the focused block.
    pub fn set_focused_block_planning(
        &mut self,
        kind: srx_editor::outliner::PlanningKind,
        date_ymd: Option<&str>,
        repeater: Option<&str>,
    ) -> Result<(), String> {
        let edit = srx_editor::outliner::set_block_planning_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            kind,
            date_ymd,
            repeater,
        )
        .ok_or_else(|| "invalid planning date, repeater, or block".to_owned())?;
        self.apply_text_edit(edit)
    }

    /// Upserts or deletes a block property on the focused block (`key:: value` / `:key: value`).
    pub fn set_focused_block_property(
        &mut self,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), String> {
        let edit = srx_editor::outliner::set_block_property_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            key,
            value,
        )
        .ok_or_else(|| "invalid property key, value, or block".to_owned())?;
        self.apply_text_edit(edit)
    }

    /// Upserts or deletes a page-level property (`key:: value` or Org `#+KEY: value`).
    pub fn set_page_property(&mut self, key: &str, value: Option<&str>) -> Result<(), String> {
        let matcher = srx_policy::LinearSecretMatcher::default();
        if matches!(
            srx_policy::SecretMatcher::scan(&matcher, key.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) || value.is_some_and(|v| {
            matches!(
                srx_policy::SecretMatcher::scan(&matcher, v.as_bytes()),
                srx_policy::ScrubStatus::SecretFound { .. }
            )
        }) {
            return Err("secret detected in page property; blocked".to_owned());
        }
        let edit = srx_editor::outliner::set_page_property_edit(
            &self.source_text,
            &self.block_tree,
            key,
            value,
        )
        .ok_or_else(|| "invalid page property key or value".to_owned())?;
        self.apply_text_edit(edit)
    }

    /// Validates a new page title and returns its vault-relative path (`pages/<slug>.md|.org`).
    pub fn create_page_rel_path(&self, raw_title: &str) -> Result<String, String> {
        let slug = srx_editor::outliner::normalize_page_slug(raw_title)
            .map_err(|e| format!("invalid page title: {e:?}"))?;
        let settings = read_configured_vault_settings(self.vault_root.as_deref());
        let dir = settings.pages_dir.trim_end_matches('/');
        let ext = if settings.preferred_format.eq_ignore_ascii_case("org") {
            "org"
        } else {
            "md"
        };
        Ok(format!("{dir}/{}.{ext}", slug.replace('/', "___")))
    }

    /// Toggles the `BlockStack` + neighbors modal overlay (used below `100` cols).
    pub fn toggle_block_stack_modal(&mut self) {
        self.block_stack_modal_open = !self.block_stack_modal_open;
    }

    /// Applies one UTF-8 byte-range edit while pausing on `LinearSecretMatcher` hits.
    pub fn apply_text_edit(&mut self, edit: TextEdit) -> Result<(), String> {
        self.apply_text_edit_inner(edit, None)
    }

    /// Applies an edit and remaps folds and zoom. `swap` names two adjacent
    /// block-index spans `(first, mid, last)` that a subtree move swaps.
    fn apply_text_edit_inner(
        &mut self,
        edit: TextEdit,
        swap: Option<(usize, usize, usize)>,
    ) -> Result<(), String> {
        let start = edit.range.start.0 as usize;
        let end = edit.range.end.0 as usize;
        if start > end || end > self.source_text.len() {
            return Err("outliner edit out of bounds".to_owned());
        }
        if !self.source_text.is_char_boundary(start) || !self.source_text.is_char_boundary(end) {
            return Err("outliner edit splits UTF-8 code point".to_owned());
        }
        let mut next = self.source_text.clone();
        next.replace_range(start..end, &edit.replacement);
        if matches!(
            LinearSecretMatcher::default().scan(next.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.status_banner = Some("AUTO-SAVE PAUSED: secret detected".to_owned());
            return Err("secret_detected".to_owned());
        }
        let old_tree = self.block_tree.clone();
        let old_collapsed = self.collapsed.clone();
        let old_zoomed = self.zoomed_block;
        if self.undo_stack.len() >= MAX_TUI_OUTLINER_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(OutlinerUndoEntry {
            text: self.source_text.clone(),
            collapsed: old_collapsed.clone(),
            zoomed_block: old_zoomed,
        });
        self.redo_stack.clear();
        self.status_banner = None;
        let rel = self.active_rel_path.clone();
        self.parse_into_buffer(rel, next);
        let new_collapsed = old_collapsed
            .iter()
            .filter_map(|&idx| {
                Self::remap_view_index(swap, &old_tree, &self.block_tree, &edit, idx)
            })
            .collect();
        let new_zoomed = old_zoomed
            .and_then(|z| Self::remap_view_index(swap, &old_tree, &self.block_tree, &edit, z));
        self.collapsed = new_collapsed;
        self.zoomed_block = new_zoomed;
        self.dirty = self.source_blake3 != self.persisted_blake3;
        Ok(())
    }

    /// Maps one fold or zoom index across the reparse that `apply_text_edit_inner` ran.
    ///
    /// A move passes the two swapped block-index spans as `swap`. Every other edit
    /// uses the exact byte-range remap in `srx_editor::outliner`.
    fn remap_view_index(
        swap: Option<(usize, usize, usize)>,
        old_tree: &BlockTree,
        new_tree: &BlockTree,
        edit: &TextEdit,
        old_idx: usize,
    ) -> Option<usize> {
        if let Some((first, mid, last)) = swap {
            let mapped = if (first..mid).contains(&old_idx) {
                old_idx + (last - mid)
            } else if (mid..last).contains(&old_idx) {
                old_idx - (mid - first)
            } else {
                old_idx
            };
            // A merge during a move can shrink the tree; never return an out-of-range index.
            return (mapped < new_tree.blocks.len()).then_some(mapped);
        }
        srx_editor::outliner::remap_block_index_after_edit(old_tree, old_idx, edit, new_tree)
    }

    /// Moves focus to the nearest visible ancestor when the current block is hidden.
    fn ensure_focus_visible(&mut self) {
        let visible = self.visible_block_indices();
        let Some(&first) = visible.first() else {
            self.focused_block = 0;
            return;
        };
        if visible.contains(&self.focused_block) {
            return;
        }
        let mut cur = self.focused_block;
        while let Some(parent) = self.block_tree.blocks.get(cur).and_then(|b| b.parent) {
            cur = parent;
            if visible.contains(&cur) {
                self.focused_block = cur;
                return;
            }
        }
        self.focused_block = self
            .zoomed_block
            .filter(|z| visible.contains(z))
            .unwrap_or(first);
    }

    /// Reverts the most recent outliner edit.
    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        if self.redo_stack.len() >= MAX_TUI_OUTLINER_UNDO {
            self.redo_stack.remove(0);
        }
        self.redo_stack.push(OutlinerUndoEntry {
            text: self.source_text.clone(),
            collapsed: self.collapsed.clone(),
            zoomed_block: self.zoomed_block,
        });
        let rel = self.active_rel_path.clone();
        self.parse_into_buffer(rel, prev.text);
        self.collapsed = prev.collapsed;
        self.zoomed_block = prev.zoomed_block;
        self.ensure_focus_visible();
        self.dirty = self.source_blake3 != self.persisted_blake3;
        self.status_banner = Some("Undid last edit".to_owned());
        true
    }

    /// Reapplies the most recently undone outliner edit.
    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        if self.undo_stack.len() >= MAX_TUI_OUTLINER_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(OutlinerUndoEntry {
            text: self.source_text.clone(),
            collapsed: self.collapsed.clone(),
            zoomed_block: self.zoomed_block,
        });
        let rel = self.active_rel_path.clone();
        self.parse_into_buffer(rel, next.text);
        self.collapsed = next.collapsed;
        self.zoomed_block = next.zoomed_block;
        self.ensure_focus_visible();
        self.dirty = self.source_blake3 != self.persisted_blake3;
        self.status_banner = Some("Redid edit".to_owned());
        true
    }

    fn focused_body_bounds(&self) -> Option<(usize, usize)> {
        let block = self.block_tree.blocks.get(self.focused_block)?;
        let start = block.content_range.start.0 as usize;
        let end = (block.content_range.end.0 as usize).min(self.source_text.len());
        if start <= end
            && self.source_text.is_char_boundary(start)
            && self.source_text.is_char_boundary(end)
        {
            Some((start, end))
        } else {
            None
        }
    }

    fn clamp_cursor_to_focused(&mut self) {
        let Some((start, end)) = self.focused_body_bounds() else {
            self.edit_cursor_byte = 0;
            return;
        };
        let body = &self.source_text[start..end];
        let mut c = self.edit_cursor_byte.min(body.len());
        while c > 0 && !body.is_char_boundary(c) {
            c -= 1;
        }
        self.edit_cursor_byte = c;
    }

    /// Enters inline edit mode on the focused block with the caret at end of line.
    pub fn enter_edit_mode(&mut self) {
        if self.block_tree.blocks.is_empty() {
            if self.active_rel_path.is_empty() {
                let vault_root = self.vault_root.clone();
                self.ensure_default_document(vault_root.as_deref());
            } else {
                let rel = self.active_rel_path.clone();
                let _ = self.apply_text_edit(TextEdit {
                    range: ByteOffset(0)..ByteOffset(self.source_text.len() as u64),
                    replacement: "- \n".to_owned(),
                });
                self.active_rel_path = rel;
            }
        }
        self.editing_mode = true;
        self.edit_cursor_byte = self
            .focused_body_bounds()
            .map_or(0, |(s, e)| e.saturating_sub(s));
    }

    /// Exits inline edit mode.
    pub fn exit_edit_mode(&mut self) {
        self.editing_mode = false;
    }

    /// Inserts one non-control character at the focused block's caret.
    pub fn insert_char_in_focused_block(&mut self, ch: char) -> bool {
        if ch.is_control() || is_invisible_or_control(ch) {
            return false;
        }
        self.clamp_cursor_to_focused();
        let Some((start, _)) = self.focused_body_bounds() else {
            return false;
        };
        let pos = ByteOffset((start + self.edit_cursor_byte) as u64);
        let mut buf = [0u8; 4];
        let rep = ch.encode_utf8(&mut buf).to_owned();
        if self
            .apply_text_edit(TextEdit {
                range: pos..pos,
                replacement: rep,
            })
            .is_ok()
        {
            self.edit_cursor_byte = self.edit_cursor_byte.saturating_add(ch.len_utf8());
            self.reset_completion();
            true
        } else {
            false
        }
    }

    /// Deletes the character before the caret, or merges with the previous block at col 0.
    pub fn backspace_in_focused_block(&mut self) -> bool {
        self.clamp_cursor_to_focused();
        if self.edit_cursor_byte == 0 {
            if self.focused_block == 0 {
                return false;
            }
            let prev_len = self
                .block_tree
                .blocks
                .get(self.focused_block - 1)
                .map(|b| (b.content_range.end.0 - b.content_range.start.0) as usize)
                .unwrap_or(0);
            let Some(edit) = merge_with_previous_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block,
            ) else {
                return false;
            };
            if self.apply_text_edit(edit).is_ok() {
                self.focused_block = self.focused_block.saturating_sub(1);
                self.edit_cursor_byte = prev_len;
                self.clamp_cursor_to_focused();
                return true;
            }
            return false;
        }
        let Some((start, end)) = self.focused_body_bounds() else {
            return false;
        };
        let body = &self.source_text[start..end];
        let prev_char_len = body[..self.edit_cursor_byte]
            .chars()
            .next_back()
            .map_or(0, char::len_utf8);
        if prev_char_len == 0 {
            return false;
        }
        let del_start = self.edit_cursor_byte - prev_char_len;
        if self
            .apply_text_edit(TextEdit {
                range: ByteOffset((start + del_start) as u64)
                    ..ByteOffset((start + self.edit_cursor_byte) as u64),
                replacement: String::new(),
            })
            .is_ok()
        {
            self.edit_cursor_byte = del_start;
            self.reset_completion();
            true
        } else {
            false
        }
    }

    /// Resets edit-mode slash/wikilink completion selection and dismissal state.
    pub fn reset_completion(&mut self) {
        self.completion_idx = 0;
        self.completion_dismissed_at = None;
    }

    /// Returns active `/<prefix>` slash command candidates at the caret (`<= 8` items).
    #[allow(clippy::type_complexity)]
    pub fn active_slash_suggestions(
        &self,
    ) -> Option<(usize, String, Vec<(&'static str, &'static str)>)> {
        const CMDS: &[(&str, &str)] = &[
            ("todo", "Task TODO"),
            ("doing", "Task DOING"),
            ("done", "Task DONE"),
            ("later", "Task LATER"),
            ("now", "Task NOW"),
            ("priority-a", "Priority [#A]"),
            ("priority-b", "Priority [#B]"),
            ("priority-c", "Priority [#C]"),
            ("scheduled", "Schedule today"),
            ("deadline", "Deadline today"),
            ("card", "Flashcard #card"),
            ("code", "Code block"),
            ("quote", "Quote block"),
            ("embed", "Embed block/page"),
            ("query", "Query block"),
            ("draw", "Whiteboard link"),
        ];
        let (start, end) = self.focused_body_bounds()?;
        let body = self.source_text.get(start..end)?;
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let prefix = &body[..cur];
        let slash_pos = prefix.rfind('/')?;
        if slash_pos > 0 && !prefix[..slash_pos].ends_with(char::is_whitespace) {
            return None;
        }
        let filter = &prefix[slash_pos + 1..];
        if filter.chars().any(char::is_whitespace) {
            return None;
        }
        let needle = filter.to_ascii_lowercase();
        let matches: Vec<(&'static str, &'static str)> = CMDS
            .iter()
            .copied()
            .filter(|(cmd, desc)| {
                needle.is_empty()
                    || cmd.contains(&needle)
                    || desc.to_ascii_lowercase().contains(&needle)
            })
            .take(8)
            .collect();
        if matches.is_empty() {
            None
        } else {
            Some((slash_pos, filter.to_owned(), matches))
        }
    }

    /// Returns active `[[<query>` wikilink candidates at the caret (`<= 8` items).
    pub fn active_wikilink_suggestions(&self) -> Option<(usize, String, Vec<String>)> {
        let (start, end) = self.focused_body_bounds()?;
        let body = self.source_text.get(start..end)?;
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let prefix = &body[..cur];
        let open_pos = prefix.rfind("[[")?;
        let query = &prefix[open_pos + 2..];
        if query.contains("]]") || query.contains('\n') {
            return None;
        }
        let needle = query.to_ascii_lowercase();
        let mut pool: Vec<String> = Vec::new();
        for p in &self.page_list {
            if !pool.iter().any(|x| x.eq_ignore_ascii_case(&p.slug)) {
                pool.push(p.slug.clone());
            }
        }
        for fav in &self.favorites {
            if !pool.iter().any(|x| x.eq_ignore_ascii_case(fav)) {
                pool.push(fav.clone());
            }
        }
        if let Some(root) = self.vault_root.as_deref() {
            for rel in Self::list_local_vault_page_rel_paths(root) {
                if let Some(slug) = srx_editor::outliner::namespace_slug_from_rel_path(&rel)
                    && !pool.iter().any(|x| x.eq_ignore_ascii_case(&slug))
                {
                    pool.push(slug);
                }
            }
        }
        let matches: Vec<String> = pool
            .into_iter()
            .filter(|s| needle.is_empty() || s.to_ascii_lowercase().contains(&needle))
            .take(8)
            .collect();
        if matches.is_empty() {
            None
        } else {
            Some((open_pos, query.to_owned(), matches))
        }
    }

    /// Returns `(hash_byte_offset, filter, candidates)` for an active `#tag` fragment before caret.
    pub fn active_tag_suggestions(&self) -> Option<(usize, String, Vec<String>)> {
        let (start, end) = self.focused_body_bounds()?;
        let body = self.source_text.get(start..end)?;
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let prefix = &body[..cur];
        let hash_pos = prefix.rfind('#')?;
        let before = &prefix[..hash_pos];
        if !before.is_empty() && !before.ends_with(char::is_whitespace) {
            return None;
        }
        let query = &prefix[hash_pos + 1..];
        if query.contains(char::is_whitespace) || query.contains('#') || query.contains('\n') {
            return None;
        }
        let needle = query.to_ascii_lowercase();
        let mut pool: Vec<String> = Vec::new();
        let mut push_unique = |tag: &str| {
            let clean = tag.trim().trim_start_matches('#');
            if !clean.is_empty() && !pool.iter().any(|x| x.eq_ignore_ascii_case(clean)) {
                pool.push(clean.to_owned());
            }
        };
        for fav in &self.favorites {
            push_unique(fav);
        }
        for p in &self.page_list {
            push_unique(&p.slug);
        }
        for (blk_idx, blk) in self.block_tree.blocks.iter().enumerate() {
            for sp in &blk.spans {
                if let srx_editor::outliner::InlineSpan::Tag(t) = sp {
                    if blk_idx == self.focused_block
                        && !query.is_empty()
                        && t.eq_ignore_ascii_case(query)
                    {
                        continue;
                    }
                    push_unique(t);
                }
            }
        }
        let matches: Vec<String> = pool
            .into_iter()
            .filter(|s| needle.is_empty() || s.to_ascii_lowercase().contains(&needle))
            .take(8)
            .collect();
        if matches.is_empty() {
            None
        } else {
            Some((hash_pos, query.to_owned(), matches))
        }
    }

    /// Replaces the active `#<query>` token with `#{tag} `.
    pub fn apply_tag_completion(&mut self, tag: &str) -> Result<bool, String> {
        let Some((hash_pos, _, _)) = self.active_tag_suggestions() else {
            return Ok(false);
        };
        let Some((start, end)) = self.focused_body_bounds() else {
            return Ok(false);
        };
        let body = self.source_text.get(start..end).unwrap_or("");
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let clean = tag.trim().trim_start_matches('#');
        let inserted = format!("#{clean} ");
        let mut updated = String::with_capacity(body.len() + inserted.len());
        updated.push_str(&body[..hash_pos]);
        updated.push_str(&inserted);
        updated.push_str(&body[cur..]);
        let new_cur = hash_pos + inserted.len();
        if let Some(edit) = srx_editor::outliner::replace_block_body_edit(
            &self.block_tree,
            self.focused_block,
            &updated,
        ) {
            self.apply_text_edit(edit)?;
            self.edit_cursor_byte = new_cur;
            self.reset_completion();
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns `(open_byte_offset, query, candidates)` for an active `((...` block ref before caret.
    #[allow(clippy::type_complexity)]
    pub fn active_block_ref_suggestions(&self) -> Option<(usize, String, Vec<(String, String)>)> {
        let (start, end) = self.focused_body_bounds()?;
        let body = self.source_text.get(start..end)?;
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let prefix = &body[..cur];
        let open_pos = prefix.rfind("((")?;
        let query = &prefix[open_pos + 2..];
        if query.contains("))") || query.contains('\n') {
            return None;
        }
        let needle = query.to_ascii_lowercase();
        let matcher = srx_policy::LinearSecretMatcher::default();
        let mut out = Vec::new();
        for blk in &self.block_tree.blocks {
            let Some(uuid) = blk.explicit_uuid.as_deref() else {
                continue;
            };
            let s = (blk.content_range.start.0 as usize).min(self.source_text.len());
            let e = (blk.content_range.end.0 as usize).min(self.source_text.len());
            let raw = self
                .source_text
                .get(s..e)
                .and_then(|sl| sl.lines().next())
                .map(str::trim)
                .unwrap_or("");
            let is_secret = matches!(
                srx_policy::SecretMatcher::scan(&matcher, raw.as_bytes()),
                srx_policy::ScrubStatus::SecretFound { .. }
            );
            let preview = if is_secret {
                "[redacted secret]".to_owned()
            } else {
                scrub_tui_text(raw).chars().take(48).collect()
            };
            let matches = needle.is_empty()
                || uuid.to_ascii_lowercase().contains(&needle)
                || (!is_secret && preview.to_ascii_lowercase().contains(&needle));
            if matches {
                out.push((uuid.to_owned(), preview));
                if out.len() >= 8 {
                    break;
                }
            }
        }
        if out.is_empty() {
            None
        } else {
            Some((open_pos, query.to_owned(), out))
        }
    }

    /// Wraps the word at the caret (or inserts an empty pair) with inline markup delimiters.
    pub fn wrap_inline_markup_at_cursor(
        &mut self,
        prefix: &str,
        suffix: &str,
    ) -> Result<bool, String> {
        let Some((start, end)) = self.focused_body_bounds() else {
            return Ok(false);
        };
        let body = self.source_text.get(start..end).unwrap_or("").to_owned();
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let mut w_start = cur;
        while w_start > 0 {
            let Some(ch) = body[..w_start].chars().next_back() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            w_start -= ch.len_utf8();
        }
        let mut w_end = cur;
        while w_end < body.len() {
            let Some(ch) = body[w_end..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            w_end += ch.len_utf8();
        }
        let (updated, new_cur) = if w_start < w_end {
            let inner = &body[w_start..w_end];
            let wrapped = format!("{prefix}{inner}{suffix}");
            let mut next = String::with_capacity(body.len() + prefix.len() + suffix.len());
            next.push_str(&body[..w_start]);
            next.push_str(&wrapped);
            next.push_str(&body[w_end..]);
            (next, w_start + wrapped.len())
        } else {
            let pair = format!("{prefix}{suffix}");
            let mut next = String::with_capacity(body.len() + pair.len());
            next.push_str(&body[..cur]);
            next.push_str(&pair);
            next.push_str(&body[cur..]);
            (next, cur + prefix.len())
        };
        if let Some(edit) = srx_editor::outliner::replace_block_body_edit(
            &self.block_tree,
            self.focused_block,
            &updated,
        ) {
            self.apply_text_edit(edit)?;
            self.edit_cursor_byte = new_cur;
            self.reset_completion();
            return Ok(true);
        }
        Ok(false)
    }

    /// Replaces the active `((<query>` token with `(({uuid}))`.
    pub fn apply_block_ref_completion(&mut self, uuid: &str) -> Result<bool, String> {
        let Some((open_pos, _, _)) = self.active_block_ref_suggestions() else {
            return Ok(false);
        };
        let Some((start, end)) = self.focused_body_bounds() else {
            return Ok(false);
        };
        let body = self.source_text.get(start..end).unwrap_or("");
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let clean = uuid.trim().trim_matches(|c| c == '(' || c == ')');
        let inserted = format!("(({clean}))");
        let mut updated = String::with_capacity(body.len() + inserted.len());
        updated.push_str(&body[..open_pos]);
        updated.push_str(&inserted);
        updated.push_str(&body[cur..]);
        let new_cur = open_pos + inserted.len();
        if let Some(edit) = srx_editor::outliner::replace_block_body_edit(
            &self.block_tree,
            self.focused_block,
            &updated,
        ) {
            self.apply_text_edit(edit)?;
            self.edit_cursor_byte = new_cur;
            self.reset_completion();
            return Ok(true);
        }
        Ok(false)
    }

    fn active_completion_trigger(&self) -> Option<(usize, usize)> {
        if let Some((pos, _, cmds)) = self.active_slash_suggestions()
            && !cmds.is_empty()
        {
            return Some((self.focused_block, pos));
        }
        if let Some((pos, _, cands)) = self.active_wikilink_suggestions()
            && !cands.is_empty()
        {
            return Some((self.focused_block, pos));
        }
        if let Some((pos, _, refs)) = self.active_block_ref_suggestions()
            && !refs.is_empty()
        {
            return Some((self.focused_block, pos));
        }
        if let Some((pos, _, tags)) = self.active_tag_suggestions()
            && !tags.is_empty()
        {
            return Some((self.focused_block, pos));
        }
        None
    }

    /// Returns `true` when an edit-mode completion menu is active and not dismissed.
    pub fn is_completion_visible(&self) -> bool {
        let Some(trig) = self.active_completion_trigger() else {
            return false;
        };
        self.completion_dismissed_at != Some(trig)
    }

    /// Moves the highlighted completion item by `delta`, wrapping around.
    pub fn move_completion_selection(&mut self, delta: isize) -> bool {
        if !self.is_completion_visible() {
            return false;
        }
        let len = if let Some((_, _, cmds)) = self.active_slash_suggestions() {
            cmds.len()
        } else if let Some((_, _, cands)) = self.active_wikilink_suggestions() {
            cands.len()
        } else if let Some((_, _, refs)) = self.active_block_ref_suggestions() {
            refs.len()
        } else if let Some((_, _, tags)) = self.active_tag_suggestions() {
            tags.len()
        } else {
            0
        };
        if len == 0 {
            return false;
        }
        self.completion_idx =
            (self.completion_idx as isize + delta).rem_euclid(len as isize) as usize;
        true
    }

    /// Dismisses the active completion menu at the current trigger position.
    pub fn dismiss_completion(&mut self) -> bool {
        if !self.is_completion_visible() {
            return false;
        }
        if let Some(trig) = self.active_completion_trigger() {
            self.completion_dismissed_at = Some(trig);
            return true;
        }
        false
    }

    /// Replaces the active `/<filter>` token with its Logseq expansion.
    pub fn apply_slash_command(&mut self, command: &str) -> Result<bool, String> {
        let Some((slash_pos, _, _)) = self.active_slash_suggestions() else {
            return Ok(false);
        };
        let Some((start, end)) = self.focused_body_bounds() else {
            return Ok(false);
        };
        let body = self.source_text.get(start..end).unwrap_or("");
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let today = Self::today_journal_rel_path(self.vault_root.as_deref());
        let today_ymd = Self::parse_journal_ymd(&today)
            .map(|(y, m, d)| format!("{y:04}-{m:02}-{d:02}"))
            .unwrap_or_else(|| "2027-01-01".to_owned());
        let replacement = match command {
            "todo" => "TODO ".to_owned(),
            "doing" => "DOING ".to_owned(),
            "done" => "DONE ".to_owned(),
            "later" => "LATER ".to_owned(),
            "now" => "NOW ".to_owned(),
            "priority-a" => "[#A] ".to_owned(),
            "priority-b" => "[#B] ".to_owned(),
            "priority-c" => "[#C] ".to_owned(),
            "scheduled" => format!("SCHEDULED: <{today_ymd}>"),
            "deadline" => format!("DEADLINE: <{today_ymd}>"),
            "card" => "#card ".to_owned(),
            "code" => "#+BEGIN_SRC ".to_owned(),
            "quote" => "#+BEGIN_QUOTE".to_owned(),
            "embed" => "{{embed [[]]}}".to_owned(),
            "query" => "{{query ()}}".to_owned(),
            "draw" => "[[whiteboard/new]]".to_owned(),
            other => format!("{other} "),
        };
        let mut updated = String::with_capacity(body.len() + replacement.len());
        updated.push_str(&body[..slash_pos]);
        updated.push_str(&replacement);
        updated.push_str(&body[cur..]);
        let new_cur = slash_pos + replacement.len();
        if let Some(edit) = srx_editor::outliner::replace_block_body_edit(
            &self.block_tree,
            self.focused_block,
            &updated,
        ) {
            self.apply_text_edit(edit)?;
            self.edit_cursor_byte = new_cur;
            self.reset_completion();
            return Ok(true);
        }
        Ok(false)
    }

    /// Replaces the active `[[<query>` token with `[[{slug}]]`.
    pub fn apply_wikilink_completion(&mut self, slug: &str) -> Result<bool, String> {
        let Some((open_pos, _, _)) = self.active_wikilink_suggestions() else {
            return Ok(false);
        };
        let Some((start, end)) = self.focused_body_bounds() else {
            return Ok(false);
        };
        let body = self.source_text.get(start..end).unwrap_or("");
        let mut cur = self.edit_cursor_byte.min(body.len());
        while cur > 0 && !body.is_char_boundary(cur) {
            cur -= 1;
        }
        let inserted = format!("[[{slug}]]");
        let mut updated = String::with_capacity(body.len() + inserted.len());
        updated.push_str(&body[..open_pos]);
        updated.push_str(&inserted);
        updated.push_str(&body[cur..]);
        let new_cur = open_pos + inserted.len();
        if let Some(edit) = srx_editor::outliner::replace_block_body_edit(
            &self.block_tree,
            self.focused_block,
            &updated,
        ) {
            self.apply_text_edit(edit)?;
            self.edit_cursor_byte = new_cur;
            self.reset_completion();
            return Ok(true);
        }
        Ok(false)
    }

    /// Accepts the currently highlighted slash or wikilink completion item.
    pub fn accept_completion(&mut self) -> Result<bool, String> {
        if !self.is_completion_visible() {
            return Ok(false);
        }
        if let Some((_, _, cmds)) = self.active_slash_suggestions()
            && !cmds.is_empty()
        {
            let idx = self.completion_idx.min(cmds.len() - 1);
            return self.apply_slash_command(cmds[idx].0);
        }
        if let Some((_, _, cands)) = self.active_wikilink_suggestions()
            && !cands.is_empty()
        {
            let idx = self.completion_idx.min(cands.len() - 1);
            let slug = cands[idx].clone();
            return self.apply_wikilink_completion(&slug);
        }
        if let Some((_, _, refs)) = self.active_block_ref_suggestions()
            && !refs.is_empty()
        {
            let idx = self.completion_idx.min(refs.len() - 1);
            let uuid = refs[idx].0.clone();
            return self.apply_block_ref_completion(&uuid);
        }
        if let Some((_, _, tags)) = self.active_tag_suggestions()
            && !tags.is_empty()
        {
            let idx = self.completion_idx.min(tags.len() - 1);
            let tag = tags[idx].clone();
            return self.apply_tag_completion(&tag);
        }
        Ok(false)
    }

    /// Deletes the character at the caret inside the focused block.
    pub fn delete_in_focused_block(&mut self) -> bool {
        self.clamp_cursor_to_focused();
        let Some((start, end)) = self.focused_body_bounds() else {
            return false;
        };
        let body = &self.source_text[start..end];
        let next_char_len = body[self.edit_cursor_byte..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        if next_char_len == 0 {
            return false;
        }
        self.apply_text_edit(TextEdit {
            range: ByteOffset((start + self.edit_cursor_byte) as u64)
                ..ByteOffset((start + self.edit_cursor_byte + next_char_len) as u64),
            replacement: String::new(),
        })
        .is_ok()
    }

    pub fn move_edit_cursor_left(&mut self) {
        self.clamp_cursor_to_focused();
        if let Some((start, end)) = self.focused_body_bounds() {
            let body = &self.source_text[start..end];
            if let Some(ch) = body[..self.edit_cursor_byte].chars().next_back() {
                self.edit_cursor_byte = self.edit_cursor_byte.saturating_sub(ch.len_utf8());
            }
        }
    }

    pub fn move_edit_cursor_right(&mut self) {
        self.clamp_cursor_to_focused();
        if let Some((start, end)) = self.focused_body_bounds() {
            let body = &self.source_text[start..end];
            if let Some(ch) = body[self.edit_cursor_byte..].chars().next() {
                self.edit_cursor_byte = (self.edit_cursor_byte + ch.len_utf8()).min(body.len());
            }
        }
    }

    pub fn move_edit_cursor_home(&mut self) {
        self.edit_cursor_byte = 0;
    }

    pub fn move_edit_cursor_end(&mut self) {
        self.edit_cursor_byte = self
            .focused_body_bounds()
            .map_or(0, |(s, e)| e.saturating_sub(s));
    }

    /// Splits the focused bullet at the caret, or inserts a sibling after its subtree when the
    /// caret is at the end of the body (outdents an empty indented bullet).
    pub fn split_or_insert_block(&mut self) -> bool {
        self.clamp_cursor_to_focused();
        if self.block_tree.grammar == DocumentGrammar::BulletOutliner
            && let Some(block) = self.block_tree.blocks.get(self.focused_block)
            && block.depth > 0
            && self
                .focused_body_bounds()
                .and_then(|(s, e)| self.source_text.get(s..e))
                .is_some_and(|body| body.trim().is_empty())
            && self.outdent_current()
        {
            self.edit_cursor_byte = 0;
            return true;
        }
        let inside_body = self
            .focused_body_bounds()
            .is_some_and(|(s, e)| self.edit_cursor_byte < e.saturating_sub(s));
        if inside_body
            && let Some(edit) = split_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block,
                self.edit_cursor_byte,
            )
            && self.apply_text_edit(edit).is_ok()
        {
            self.focused_block =
                (self.focused_block + 1).min(self.block_tree.blocks.len().saturating_sub(1));
            self.edit_cursor_byte = 0;
            return true;
        }
        self.insert_sibling_and_edit()
    }

    /// Inserts a new sibling block after the focused subtree and enters edit mode.
    pub fn insert_sibling_and_edit(&mut self) -> bool {
        if let Some(edit) =
            insert_sibling_block_edit(&self.source_text, &self.block_tree, self.focused_block, "")
        {
            let next_idx = subtree_end_idx(&self.block_tree, self.focused_block);
            if self.apply_text_edit(edit).is_ok() {
                self.focused_block = next_idx.min(self.block_tree.blocks.len().saturating_sub(1));
                self.edit_cursor_byte = 0;
                self.editing_mode = true;
                return true;
            }
        }
        false
    }

    /// Inserts a new child block at the end of the focused subtree and enters edit mode.
    pub fn insert_child_and_edit(&mut self) -> bool {
        if let Some(edit) =
            insert_child_block_edit(&self.source_text, &self.block_tree, self.focused_block, "")
        {
            let next_idx = subtree_end_idx(&self.block_tree, self.focused_block);
            if self.apply_text_edit(edit).is_ok() {
                self.focused_block = next_idx.min(self.block_tree.blocks.len().saturating_sub(1));
                self.edit_cursor_byte = 0;
                self.editing_mode = true;
                return true;
            }
        }
        false
    }

    /// Cycles task marker on the focused block honoring `preferred_workflow_later`.
    pub fn toggle_task_current(&mut self) -> bool {
        let Some(edit) = toggle_task_with_workflow_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            self.preferred_workflow_later,
        ) else {
            return false;
        };
        self.apply_text_edit(edit).is_ok()
    }

    /// Cycles priority badge on the focused block (`[#A]`/`[#B]`/`[#C]`/none).
    pub fn cycle_priority_current(&mut self) -> bool {
        let Some(edit) =
            cycle_priority_edit(&self.source_text, &self.block_tree, self.focused_block)
        else {
            return false;
        };
        self.apply_text_edit(edit).is_ok()
    }

    /// Indents the focused `BulletOutliner` subtree (or single block) by two spaces.
    pub fn indent_current(&mut self) -> bool {
        let edit = indent_subtree_edit(&self.source_text, &self.block_tree, self.focused_block)
            .or_else(|| indent_block_edit(&self.block_tree, self.focused_block));
        edit.is_some_and(|e| self.apply_text_edit(e).is_ok())
    }

    /// Outdents the focused `BulletOutliner` subtree (or single block) by up to two spaces.
    pub fn outdent_current(&mut self) -> bool {
        let edit = outdent_subtree_edit(&self.source_text, &self.block_tree, self.focused_block)
            .or_else(|| {
                outdent_block_edit(&self.source_text, &self.block_tree, self.focused_block)
            });
        edit.is_some_and(|e| self.apply_text_edit(e).is_ok())
    }

    /// Moves the focused subtree one sibling slot up.
    pub fn move_subtree_up(&mut self) -> bool {
        let Some(edit) =
            move_subtree_up_edit(&self.source_text, &self.block_tree, self.focused_block)
        else {
            return false;
        };
        let depth = self.block_tree.blocks[self.focused_block].depth;
        let mut target = self.focused_block;
        while target > 0 {
            target -= 1;
            if self.block_tree.blocks[target].depth == depth {
                break;
            }
        }
        let cur_end = subtree_end_idx(&self.block_tree, self.focused_block);
        let swap = (target, self.focused_block, cur_end);
        if self.apply_text_edit_inner(edit, Some(swap)).is_ok() {
            self.focused_block = target;
            true
        } else {
            false
        }
    }

    /// Moves the focused subtree one sibling slot down.
    pub fn move_subtree_down(&mut self) -> bool {
        let Some(edit) =
            move_subtree_down_edit(&self.source_text, &self.block_tree, self.focused_block)
        else {
            return false;
        };
        let next_idx = subtree_end_idx(&self.block_tree, self.focused_block);
        let moved_len = next_idx.saturating_sub(self.focused_block);
        let next_sub_end = subtree_end_idx(&self.block_tree, next_idx);
        let target = next_sub_end.saturating_sub(moved_len);
        let swap = (self.focused_block, next_idx, next_sub_end);
        if self.apply_text_edit_inner(edit, Some(swap)).is_ok() {
            self.focused_block = target.min(self.block_tree.blocks.len().saturating_sub(1));
            true
        } else {
            false
        }
    }

    /// Toggles subtree zoom on the focused block.
    pub fn toggle_zoom_current(&mut self) -> bool {
        if self.zoomed_block == Some(self.focused_block) {
            self.zoomed_block = None;
            return false;
        }
        if self.focused_block < self.block_tree.blocks.len() {
            self.zoomed_block = Some(self.focused_block);
            true
        } else {
            false
        }
    }

    /// Exits subtree zoom.
    pub fn unzoom(&mut self) {
        self.zoomed_block = None;
    }

    /// Zooms to a validated block index or clears zoom on `None`.
    pub fn zoom_to_block(&mut self, idx: Option<usize>) -> Result<(), String> {
        match idx {
            None => {
                self.zoomed_block = None;
                Ok(())
            }
            Some(z) if z < self.block_tree.blocks.len() => {
                self.zoomed_block = Some(z);
                self.focused_block = z;
                Ok(())
            }
            Some(_) => Err("block index out of range".to_owned()),
        }
    }

    /// Returns the ancestor block indices for the active zoomed subtree breadcrumbs.
    pub fn zoomed_breadcrumb_indices(&self) -> Vec<usize> {
        self.zoomed_block
            .map(|z| block_ancestor_chain(&self.block_tree, z))
            .unwrap_or_default()
    }

    /// Inserts a validated child or sibling block after the focused block's subtree.
    pub fn insert_block_with_text(&mut self, as_child: bool, body: &str) -> Result<usize, String> {
        let trimmed = body.trim();
        if trimmed.is_empty()
            || trimmed.len() > 4096
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.chars().any(is_invisible_or_control)
        {
            return Err("invalid block text".to_owned());
        }
        if matches!(
            LinearSecretMatcher::default().scan(trimmed.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected in block text; blocked".to_owned());
        }
        let next_idx = subtree_end_idx(&self.block_tree, self.focused_block);
        let edit_opt = if as_child {
            insert_child_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block,
                trimmed,
            )
        } else {
            insert_sibling_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block,
                trimmed,
            )
        };
        let edit =
            edit_opt.ok_or_else(|| "focused block cannot accept inserted block".to_owned())?;
        self.apply_text_edit(edit)?;
        let inserted = next_idx.min(self.block_tree.blocks.len().saturating_sub(1));
        self.focused_block = inserted;
        Ok(inserted)
    }

    /// Exports the active note or zoomed subtree cleanly while blocking secrets fail-closed.
    pub fn export_active_clean(&self, format: CleanExportFormat) -> Result<String, String> {
        if self.active_rel_path.is_empty() && self.source_text.is_empty() {
            return Err("no active outliner document".to_owned());
        }
        if matches!(
            LinearSecretMatcher::default().scan(self.source_text.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err("secret detected in note; export blocked".to_owned());
        }
        Ok(export_clean_outliner(
            &self.active_rel_path,
            &self.source_text,
            self.zoomed_block,
            format,
        ))
    }

    /// Deletes the focused block and its descendant subtree with undo support.
    pub fn delete_focused_subtree(&mut self) -> bool {
        let Some(edit) = delete_subtree_edit(&self.block_tree, self.focused_block) else {
            return false;
        };
        if self.apply_text_edit(edit).is_err() {
            return false;
        }
        self.focused_block = self
            .focused_block
            .min(self.block_tree.blocks.len().saturating_sub(1));
        if self
            .zoomed_block
            .is_some_and(|z| z >= self.block_tree.blocks.len())
        {
            self.zoomed_block = None;
        }
        true
    }

    /// Discovers unique `template:: <name>` entries across configured pages and journals directories.
    pub fn list_vault_templates(vault_root: &Path) -> Vec<String> {
        const MAX_SCAN_FILES: usize = 64;
        const MAX_TEMPLATE_FILE_BYTES: u64 = 1_048_576;
        let settings = read_configured_vault_settings(Some(vault_root));
        let mut scanned = 0usize;
        let mut seen = BTreeSet::new();
        let mut names = Vec::new();
        for dir_name in [settings.pages_dir.as_str(), settings.journals_dir.as_str()] {
            let dir_path = vault_root.join(dir_name);
            let Ok(meta) = std::fs::symlink_metadata(&dir_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            for entry in entries.flatten() {
                if scanned >= MAX_SCAN_FILES {
                    break;
                }
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !file_name.ends_with(".md") && !file_name.ends_with(".org") {
                    continue;
                }
                let Ok(fmeta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if fmeta.file_type().is_symlink()
                    || !fmeta.file_type().is_file()
                    || fmeta.len() > MAX_TEMPLATE_FILE_BYTES
                {
                    continue;
                }
                scanned += 1;
                let Some(text) = srx_sys::read_regular_file_capped(
                    &path,
                    MAX_TEMPLATE_FILE_BYTES,
                    "outliner-template",
                )
                .ok()
                .and_then(|b| String::from_utf8(b).ok()) else {
                    continue;
                };
                let rel = format!("{dir_name}/{file_name}");
                let tree = parse_outliner(&rel, true, &text);
                for tpl in extract_templates(&text, &tree) {
                    let key = tpl.name.to_ascii_lowercase();
                    if seen.insert(key) {
                        names.push(tpl.name);
                        if names.len() >= 64 {
                            names.sort_by_key(|a| a.to_ascii_lowercase());
                            return names;
                        }
                    }
                }
            }
        }
        names.sort_by_key(|a| a.to_ascii_lowercase());
        names
    }

    /// Toggles the active page in `favorites` and atomically persists `.srx/logseq.toml`.
    pub fn toggle_favorite_active_page(&mut self, vault_root: &Path) -> Result<bool, String> {
        let slug = self.active_slug.trim().to_owned();
        if slug.is_empty() {
            return Err("no active page".to_owned());
        }
        let srx_dir = vault_root.join(".srx");
        match std::fs::symlink_metadata(&srx_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("refusing non-directory or symlink .srx path".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&srx_dir)
                    .map_err(|err| format!("create .srx failed: {err}"))?;
            }
            Err(e) => return Err(format!("stat .srx failed: {e}")),
        }
        let cfg_path = srx_dir.join("logseq.toml");
        let existing = match std::fs::symlink_metadata(&cfg_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
                }
                let bytes =
                    srx_sys::read_regular_file_capped(&cfg_path, 64 * 1024, "outliner config")
                        .map_err(|e| format!("read logseq.toml failed: {e}"))?;
                String::from_utf8(bytes)
                    .map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
        };

        let mut next_favs = self.favorites.clone();
        let added = if let Some(pos) = next_favs.iter().position(|f| f.eq_ignore_ascii_case(&slug))
        {
            next_favs.remove(pos);
            false
        } else {
            if next_favs.len() >= 64 {
                return Err("favorites limit (64) reached".to_owned());
            }
            next_favs.push(slug);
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
        self.favorites = next_favs;
        Ok(added)
    }

    /// Atomically updates `<vault_root>/.srx/logseq.toml` `[outliner]` settings and resyncs state.
    pub(crate) fn update_vault_settings(
        &mut self,
        vault_root: &Path,
        patch: &TuiVaultSettingsPatch,
    ) -> Result<TuiVaultSettings, String> {
        let mut updates: Vec<(String, Option<String>)> = Vec::new();
        if let Some(fmt) = &patch.preferred_format {
            let lower = fmt.trim().to_ascii_lowercase();
            if !matches!(lower.as_str(), "markdown" | "org") {
                return Err("preferred_format must be 'markdown' or 'org'".to_owned());
            }
            updates.push(("preferred_format".to_owned(), Some(lower)));
        }
        if let Some(wf) = &patch.preferred_workflow {
            let lower = wf.trim().to_ascii_lowercase();
            let norm = match lower.as_str() {
                "todo" => "todo",
                "now" | "later" => "now",
                _ => return Err("preferred_workflow must be 'todo', 'now', or 'later'".to_owned()),
            };
            updates.push(("preferred_workflow".to_owned(), Some(norm.to_owned())));
        }
        if let Some(home_opt) = &patch.default_home {
            match home_opt {
                None => updates.push(("default_home".to_owned(), None)),
                Some(raw_home) => {
                    let Some(clean) = sanitize_overlay_page_name(raw_home) else {
                        return Err("invalid default_home page name".to_owned());
                    };
                    if matches!(
                        LinearSecretMatcher::default().scan(clean.as_bytes()),
                        ScrubStatus::SecretFound { .. }
                    ) {
                        return Err("secret detected in default_home; blocked".to_owned());
                    }
                    updates.push(("default_home".to_owned(), Some(clean)));
                }
            }
        }
        let is_valid_dir = |raw: &str| {
            let b = raw.as_bytes();
            !b.is_empty()
                && b.len() <= 64
                && b[0].is_ascii_alphanumeric()
                && b[1..]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        };
        if let Some(pd) = &patch.pages_dir {
            let t = pd.trim();
            if !is_valid_dir(t) {
                return Err("invalid pages_directory segment".to_owned());
            }
            updates.push(("pages_directory".to_owned(), Some(t.to_owned())));
        }
        if let Some(jd) = &patch.journals_dir {
            let t = jd.trim();
            if !is_valid_dir(t) {
                return Err("invalid journals_directory segment".to_owned());
            }
            updates.push(("journals_directory".to_owned(), Some(t.to_owned())));
        }

        let srx_dir = vault_root.join(".srx");
        match std::fs::symlink_metadata(&srx_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("refusing non-directory or symlink .srx path".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&srx_dir)
                    .map_err(|err| format!("create .srx failed: {err}"))?;
            }
            Err(e) => return Err(format!("stat .srx failed: {e}")),
        }
        let cfg_path = srx_dir.join("logseq.toml");
        let raw = match std::fs::symlink_metadata(&cfg_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
                }
                let bytes =
                    srx_sys::read_regular_file_capped(&cfg_path, 64 * 1024, "outliner config")
                        .map_err(|e| format!("read logseq.toml failed: {e}"))?;
                String::from_utf8(bytes)
                    .map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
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
        self.sync_vault_settings(vault_root);
        Ok(read_configured_vault_settings(Some(vault_root)))
    }

    /// Atomically adds, updates, or deletes a declarative macro in `<vault_root>/.srx/logseq.toml`.
    pub(crate) fn upsert_vault_macro(
        &mut self,
        vault_root: &Path,
        name: &str,
        template: Option<&str>,
    ) -> Result<TuiVaultSettings, String> {
        let trimmed_name = name.trim();
        if !srx_editor::outliner::is_valid_macro_name(trimmed_name) {
            return Err("invalid or reserved macro name".to_owned());
        }
        let lower = trimmed_name.to_ascii_lowercase();
        let existing = read_configured_vault_settings(Some(vault_root));
        let clean_tpl = match template.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(tpl) => {
                if !srx_editor::outliner::is_safe_macro_template(tpl) {
                    return Err(
                        "unsafe macro template (max 256 bytes, single-line, no HTML/script/BiDi)"
                            .to_owned(),
                    );
                }
                if matches!(
                    LinearSecretMatcher::default().scan(tpl.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) {
                    return Err("secret detected in macro template; blocked".to_owned());
                }
                if !existing.macros.contains_key(&lower) && existing.macros.len() >= 64 {
                    return Err("macros limit (64) reached".to_owned());
                }
                Some(tpl)
            }
        };

        let srx_dir = vault_root.join(".srx");
        match std::fs::symlink_metadata(&srx_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("refusing non-directory or symlink .srx path".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&srx_dir)
                    .map_err(|err| format!("create .srx failed: {err}"))?;
            }
            Err(e) => return Err(format!("stat .srx failed: {e}")),
        }
        let cfg_path = srx_dir.join("logseq.toml");
        let raw = match std::fs::symlink_metadata(&cfg_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
                }
                let bytes =
                    srx_sys::read_regular_file_capped(&cfg_path, 64 * 1024, "outliner config")
                        .map_err(|e| format!("read logseq.toml failed: {e}"))?;
                String::from_utf8(bytes)
                    .map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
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
        self.sync_vault_settings(vault_root);
        Ok(read_configured_vault_settings(Some(vault_root)))
    }

    /// Scans the active buffer and configured `pages_dir` (`<= 128` files) for `template:: <name>`
    /// and inserts the expanded blocks after the focused block.
    pub fn apply_template_from_vault(
        &mut self,
        vault_root: &Path,
        template_name: &str,
    ) -> Result<usize, String> {
        let needle = template_name.trim();
        if needle.is_empty() {
            return Err("template name must not be empty".to_owned());
        }
        let mut found =
            srx_editor::outliner::extract_templates(&self.source_text, &self.block_tree)
                .into_iter()
                .find(|t| t.name.eq_ignore_ascii_case(needle));
        if found.is_none() {
            let settings = read_configured_vault_settings(Some(vault_root));
            let pages_dir = vault_root.join(&settings.pages_dir);
            if let Ok(entries) = std::fs::read_dir(&pages_dir) {
                for entry in entries.flatten().take(128) {
                    let path = entry.path();
                    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !file_name.ends_with(".md") && !file_name.ends_with(".org") {
                        continue;
                    }
                    let rel = format!("{}/{file_name}", settings.pages_dir);
                    if let Ok(Some(text)) = Self::safe_read_vault_file(vault_root, &rel) {
                        let tree = parse_outliner(&rel, true, &text);
                        if let Some(tpl) = srx_editor::outliner::extract_templates(&text, &tree)
                            .into_iter()
                            .find(|t| t.name.eq_ignore_ascii_case(needle))
                        {
                            found = Some(tpl);
                            break;
                        }
                    }
                }
            }
        }
        let Some(tpl) = found else {
            return Err(format!("template '{needle}' not found"));
        };
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let today = local_today_ymd(secs, srx_sys::timezone::local_offset_secs_at(secs));
        let line_count = tpl.lines.len();
        let edit = srx_editor::outliner::insert_template_after_block_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block,
            &tpl,
            today,
        )
        .ok_or_else(|| "cannot insert template in current document grammar".to_owned())?;
        self.apply_text_edit(edit)?;
        Ok(line_count)
    }

    /// Returns the first `[[wikilink]]` target inside the focused block.
    pub fn first_wikilink_in_focused(&self) -> Option<String> {
        let block = self.block_tree.blocks.get(self.focused_block)?;
        for span in &block.spans {
            if let InlineSpan::WikiLink(target) = span {
                let trimmed = target.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
        None
    }

    /// Pins the focused block into the `BlockStack` drawer.
    pub fn pin_focused_to_block_stack(&mut self) -> bool {
        let Some(block) = self.block_tree.blocks.get(self.focused_block) else {
            return false;
        };
        let (s, e) = (
            block.content_range.start.0 as usize,
            (block.content_range.end.0 as usize).min(self.source_text.len()),
        );
        let raw = self.source_text.get(s..e).unwrap_or("");
        let (redacted, _) = LinearSecretMatcher::default().redact(raw);
        let preview = scrub_tui_text(&redacted);
        self.block_stack.push_dedup(BlockStackRef {
            slug: self.active_slug.clone(),
            rel_path: self.active_rel_path.clone(),
            ord: u32::try_from(self.focused_block).unwrap_or(u32::MAX),
            explicit_uuid: block.explicit_uuid.clone(),
            title: scrub_tui_text(&self.active_slug),
            preview_redacted: preview.chars().take(72).collect(),
        });
        self.status_banner = Some(format!(
            "Pinned {}#{} to BlockStack",
            self.active_slug, self.focused_block
        ));
        true
    }

    /// Toggles answer visibility on the active SRS card.
    pub fn toggle_srs_answer(&mut self) {
        self.srs_answer_revealed = !self.srs_answer_revealed;
    }

    /// Moves Graph View node selection one entry up.
    pub fn select_prev_graph_node(&mut self) {
        self.graph_selected_idx = self.graph_selected_idx.saturating_sub(1);
    }

    /// Moves Graph View node selection one entry down.
    pub fn select_next_graph_node(&mut self) {
        let len = self.graph_layout.as_ref().map_or(0, |l| l.nodes.len());
        if self.graph_selected_idx + 1 < len {
            self.graph_selected_idx += 1;
        }
    }

    /// Returns the slug of the currently selected Graph View node.
    pub fn selected_graph_slug(&self) -> Option<String> {
        self.graph_layout
            .as_ref()?
            .nodes
            .get(self.graph_selected_idx)
            .map(|n| n.slug.clone())
    }

    /// Applies a `CMD_SRS_DUE_LIST` response onto TUI SRS state.
    pub fn apply_srs_due_resp(&mut self, resp: srx_proto::SrsDueListResp) {
        self.srs_due_total = resp.due_total;
        self.srs_cards = resp.cards;
        self.selected_srs_idx = self
            .selected_srs_idx
            .min(self.srs_cards.len().saturating_sub(1));
    }

    /// Applies a `CMD_SRS_RECORD_REVIEW` response and advances the selected card cursor.
    pub fn apply_srs_review_resp(&mut self, resp: srx_proto::SrsRecordReviewResp) {
        let updated = resp.card;
        if let Some(slot) = self
            .srs_cards
            .iter_mut()
            .find(|c| c.block_id == updated.block_id)
        {
            *slot = updated.clone();
        }
        self.srs_answer_revealed = false;
        self.status_banner = Some(format!(
            "Reviewed '{}' ({:?}) — next interval {}d",
            updated.slug, updated.last_rating, updated.interval_days
        ));
        if self.selected_srs_idx + 1 < self.srs_cards.len() {
            self.selected_srs_idx += 1;
        }
    }

    /// Applies a `CMD_GRAPH_FORCE_LAYOUT` response onto TUI Graph View state.
    pub fn apply_graph_layout_resp(&mut self, resp: srx_proto::GraphForceLayoutResp) {
        self.graph_selected_idx = self
            .graph_selected_idx
            .min(resp.nodes.len().saturating_sub(1));
        self.graph_layout = Some(resp);
    }

    /// Moves SRS card selection one entry up.
    pub fn select_prev_srs_card(&mut self) {
        let next = self.selected_srs_idx.saturating_sub(1);
        if next != self.selected_srs_idx {
            self.selected_srs_idx = next;
            self.srs_answer_revealed = false;
        }
    }

    /// Moves SRS card selection one entry down.
    pub fn select_next_srs_card(&mut self) {
        if self.selected_srs_idx + 1 < self.srs_cards.len() {
            self.selected_srs_idx += 1;
            self.srs_answer_revealed = false;
        }
    }

    /// Resolves a note ref page: a `pages/` or `journals/` path stays a path, else `resolve_slug`.
    fn resolve_note_page(
        &self,
        vault_root: &Path,
        page: &str,
    ) -> Result<(String, Option<String>), String> {
        let settings = read_configured_vault_settings(Some(vault_root));
        let dirs = [
            "pages",
            "journals",
            settings.pages_dir.as_str(),
            settings.journals_dir.as_str(),
        ];
        let is_path = dirs
            .iter()
            .any(|dir| page.strip_prefix(dir).is_some_and(|r| r.starts_with('/')));
        if !is_path {
            let slug = page
                .strip_suffix(".md")
                .or_else(|| page.strip_suffix(".org"))
                .unwrap_or(page);
            return self.resolve_slug(vault_root, slug);
        }
        if page.ends_with(".md") || page.ends_with(".org") {
            let text = Self::safe_read_vault_file(vault_root, page)?;
            return Ok((page.to_owned(), text));
        }
        let exts = if settings.preferred_format == "org" {
            ["org", "md"]
        } else {
            ["md", "org"]
        };
        for ext in exts {
            let rel = format!("{page}.{ext}");
            if let Some(text) = Self::safe_read_vault_file(vault_root, &rel)? {
                return Ok((rel, Some(text)));
            }
        }
        Ok((format!("{page}.{}", exts[0]), None))
    }

    /// Activates the TUI outliner from a validated `SrxRefUri::Note` jump target.
    pub fn open_note_ref(&mut self, uri: &srx_kit::SrxRefUri) -> Result<String, String> {
        let srx_kit::SrxRefUri::Note { page, block_id } = uri else {
            return Err("tui outliner accepts only srx-ref://note/ targets".to_owned());
        };
        // Load the target page so a later save never writes this buffer to another path.
        let rel_path = if let Some(root) = self.vault_root.clone() {
            let (rel, text) = self.resolve_note_page(&root, page)?;
            if rel != self.active_rel_path {
                self.open_resolved_page_with_history(&root, &rel, text, true);
            }
            rel
        } else {
            let rel = if page.starts_with("journals/") || page.starts_with("pages/") {
                if page.ends_with(".md") {
                    page.clone()
                } else {
                    format!("{page}.md")
                }
            } else if page.ends_with(".md") {
                format!("pages/{page}")
            } else {
                format!("pages/{page}.md")
            };
            if rel != self.active_rel_path {
                self.load_document_from_disk(rel.clone(), "");
            }
            rel
        };
        self.active = true;
        self.active_rel_path = rel_path.clone();
        self.active_slug = page_slug_from_rel_path(&rel_path);
        if let Some(target_id) = block_id.as_deref()
            && let Some(idx) = self
                .block_tree
                .blocks
                .iter()
                .position(|b| b.explicit_uuid.as_deref() == Some(target_id))
        {
            self.focused_block = idx;
        }
        self.status_banner = Some(match block_id.as_deref() {
            Some(id) => format!("Opened {rel_path}#{id}"),
            None => format!("Opened {rel_path}"),
        });
        Ok(rel_path)
    }
}

#[cfg(test)]
fn spans_to_plain(spans: &[InlineSpan]) -> String {
    let empty = BTreeMap::new();
    spans_to_plain_with_macros(spans, &empty)
}

#[cfg(test)]
fn spans_to_plain_with_macros(spans: &[InlineSpan], macros: &BTreeMap<String, String>) -> String {
    let empty = BTreeMap::new();
    spans_to_plain_with_context(spans, macros, &empty)
}

fn spans_to_plain_with_context(
    spans: &[InlineSpan],
    macros: &BTreeMap<String, String>,
    transclusions: &BTreeMap<String, srx_editor::outliner::TransclusionTarget>,
) -> String {
    let mut out = String::new();
    for span in spans {
        match span {
            InlineSpan::Text(s)
            | InlineSpan::Bold(s)
            | InlineSpan::Italic(s)
            | InlineSpan::Code(s)
            | InlineSpan::Highlight(s)
            | InlineSpan::Strike(s)
            | InlineSpan::Url(s) => out.push_str(s),
            InlineSpan::Cloze(_) => out.push_str("[...]"),
            InlineSpan::Query(s) => out.push_str(&format!("{{{{query {s}}}}}")),
            InlineSpan::EmbedPage(s) => {
                let key = srx_editor::outliner::transclusion_page_key(s);
                if let Some(t) = transclusions.get(&key) {
                    out.push_str(&format!("[embed: {}]", t.text.replace('\n', " | ")));
                } else {
                    out.push_str(&format!("[embed-page: {s}]"));
                }
            }
            InlineSpan::EmbedBlock(s) => {
                let emb_key = srx_editor::outliner::transclusion_embed_block_key(s);
                let ref_key = srx_editor::outliner::transclusion_block_key(s);
                if let Some(t) = transclusions
                    .get(&emb_key)
                    .or_else(|| transclusions.get(&ref_key))
                {
                    out.push_str(&format!("[embed: {}]", t.text.replace('\n', " | ")));
                } else {
                    out.push_str(&format!("[embed-block: {s}]"));
                }
            }
            InlineSpan::Math(s) => out.push_str(&format!("${s}$")),
            InlineSpan::DisplayMath(s) => out.push_str(&format!("$${s}$$")),
            InlineSpan::WikiLink(s) => {
                out.push_str("[[");
                out.push_str(s);
                out.push_str("]]");
            }
            InlineSpan::Tag(s) => {
                out.push('#');
                out.push_str(s);
            }
            InlineSpan::BlockRef(s) => {
                let key = srx_editor::outliner::transclusion_block_key(s);
                if let Some(t) = transclusions.get(&key) {
                    out.push_str(&t.text);
                } else {
                    out.push_str("((");
                    out.push_str(s);
                    out.push_str("))");
                }
            }
            InlineSpan::EmbedCode(s) => out.push_str(&format!("[embed-code: {s}]")),
            InlineSpan::EmbedThread(s) => out.push_str(&format!("[embed-thread: {s}]")),
            InlineSpan::EmbedTerminal(s) => out.push_str(&format!("[embed-terminal: {s}]")),
            InlineSpan::ExternalLink { label, url } => out.push_str(&format!("{label} ({url})")),
            InlineSpan::Video(u) => out.push_str(&format!("[video: {u}]")),
            InlineSpan::Renderer(r) => out.push_str(&format!("[renderer: {r}]")),
            InlineSpan::Macro { name, args } => {
                if let Some(expanded) =
                    srx_editor::outliner::expand_outliner_macro(name, args, macros)
                {
                    out.push_str(&expanded);
                } else if args.is_empty() {
                    out.push_str(&format!("{{{{{name}}}}}"));
                } else {
                    out.push_str(&format!("{{{{{name} {}}}}}", args.join(", ")));
                }
            }
            InlineSpan::Image { alt, path } => {
                let label = if alt.trim().is_empty() {
                    path.as_str()
                } else {
                    alt.trim()
                };
                out.push_str(&format!("[image: {label}]"));
            }
        }
    }
    out
}

fn build_sidebar_lines(state: &TuiOutlinerState) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        format!("BlockStack ({})", state.block_stack.refs.len()),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if state.block_stack.refs.is_empty() {
        lines.push(Line::from("  (empty)"));
    } else {
        for item in state.block_stack.refs.iter().take(12) {
            lines.push(Line::from(format!(
                "  • {} — {}",
                scrub_tui_text(&item.title),
                scrub_tui_text(&item.preview_redacted)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Neighbors (1-2 hops)",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if let Some(model) = &state.neighbors {
        for node in model.nodes.iter().take(12) {
            lines.push(Line::from(format!(
                "  h{} {}",
                node.hop,
                scrub_tui_text(&node.title)
            )));
        }
    } else {
        lines.push(Line::from("  (dormant)"));
    }
    if !state.backlinks.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Backlinks ({})", state.backlinks.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for hit in state.backlinks.iter().take(8) {
            let badge = if hit.linked { "linked" } else { "unlinked" };
            lines.push(Line::from(format!(
                "  ← {} [{badge}]",
                scrub_tui_text(&hit.src_slug)
            )));
        }
    }
    if !state.favorites.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Favorites ({})", state.favorites.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for fav in state.favorites.iter().take(8) {
            lines.push(Line::from(format!("  ★ {}", scrub_tui_text(fav))));
        }
    }
    let ns_h = state.namespace_hierarchy(None);
    if !ns_h.children.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Hierarchy ({})", ns_h.children.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for node in ns_h.children.iter().take(12) {
            let pad = "  ".repeat(node.depth.min(4));
            lines.push(Line::from(format!(
                "  {pad}- {}",
                scrub_tui_text(&node.slug)
            )));
        }
    }
    if !state.recent_pages.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Recent ({})", state.recent_pages.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for rel in state.recent_pages.iter().take(6) {
            let slug = rel
                .rsplit('/')
                .next()
                .unwrap_or(rel.as_str())
                .strip_suffix(".md")
                .or_else(|| {
                    rel.rsplit('/')
                        .next()
                        .unwrap_or(rel.as_str())
                        .strip_suffix(".org")
                })
                .unwrap_or(rel.as_str());
            lines.push(Line::from(format!("  • {}", scrub_tui_text(slug))));
        }
    }
    lines
}

/// Renders the peer Outliner view inside `area`.
pub fn render_outliner_pane(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let state = &app.outliner;
    let ascii_only = app.output_cap == OutputCapability::NoColor;
    match state.view_mode {
        TuiOutlinerViewMode::Journals => {
            let days = state.recent_journals_stream(14);
            let mut lines = Vec::new();
            if let Some(banner) = &state.status_banner {
                lines.push(Line::from(Span::styled(
                    scrub_tui_text(banner),
                    Style::default().add_modifier(Modifier::BOLD),
                )));
            }
            if days.is_empty() {
                lines.push(Line::from("No journal entries found in this vault."));
            } else {
                let sel = state.journals_selected_idx.min(days.len() - 1);
                for (i, (label, _rel, preview)) in days.iter().enumerate() {
                    let marker = if i == sel { ">" } else { " " };
                    let style = if i == sel {
                        Style::default().add_modifier(Modifier::REVERSED)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!("{marker} {}  {preview}", scrub_tui_text(label)),
                        style,
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from("j/k:Move Enter:Open Esc:Back"));
            let title = format!(" Journals Stream ({}) ", days.len());
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(title)
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Pages => {
            let catalog = state.all_pages_catalog();
            let mut lines = Vec::new();
            if let Some(banner) = &state.status_banner {
                lines.push(Line::from(Span::styled(
                    scrub_tui_text(banner),
                    Style::default().add_modifier(Modifier::BOLD),
                )));
            }
            if catalog.is_empty() {
                lines.push(Line::from(if state.pages_only_favorites {
                    "No favorite pages yet. Press f to show all pages."
                } else {
                    "No pages indexed in this vault."
                }));
            } else {
                let sel = state.pages_selected_idx.min(catalog.len() - 1);
                for (i, (slug, rel, is_fav)) in catalog.iter().enumerate() {
                    let marker = if i == sel { ">" } else { " " };
                    let star = if *is_fav { "★ " } else { "" };
                    let style = if i == sel {
                        Style::default().add_modifier(Modifier::REVERSED)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{marker} {star}{}  ({})",
                            scrub_tui_text(slug),
                            scrub_tui_text(rel)
                        ),
                        style,
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from("j/k:Move f:Favs Enter:Open Esc:Back"));
            let title = if state.pages_only_favorites {
                format!(" Favorite Pages ({}) ", catalog.len())
            } else {
                format!(" All Pages ({}) ", catalog.len())
            };
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(title)
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Srs => {
            let mut lines = Vec::new();
            if let Some(banner) = &state.status_banner {
                lines.push(Line::from(Span::styled(
                    scrub_tui_text(banner),
                    Style::default().add_modifier(Modifier::BOLD),
                )));
            }
            if state.srs_cards.is_empty() {
                lines.push(Line::from("No #card items due."));
            } else {
                for (idx, card) in state.srs_cards.iter().take(20).enumerate() {
                    let selected = idx == state.selected_srs_idx;
                    let prefix = if selected { "> " } else { "  " };
                    let style = if selected {
                        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{prefix}[{}] ease={}bp int={}d — {}",
                            scrub_tui_text(&card.slug),
                            card.ease_bp,
                            card.interval_days,
                            scrub_tui_text(&card.prompt_redacted)
                        ),
                        style,
                    )));
                    if selected {
                        if state.srs_answer_revealed {
                            let answer = if card.answer_redacted.trim().is_empty() {
                                "(no answer body)".to_owned()
                            } else {
                                scrub_tui_text(&card.answer_redacted)
                            };
                            lines.push(Line::from(Span::styled(
                                format!("    Answer: {answer}"),
                                Style::default().add_modifier(Modifier::BOLD),
                            )));
                        } else {
                            lines.push(Line::from("    [Space/Enter to reveal answer]"));
                        }
                    }
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Space:Flip 1:Again 2:Hard 3:Good 4:Easy | /outliner | /graph | Esc:Back",
            ));
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(format!(" SRS Review Queue (due {}) ", state.srs_due_total))
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Graph => {
            let mut lines = Vec::new();
            if let Some(banner) = &state.status_banner {
                lines.push(Line::from(Span::styled(
                    scrub_tui_text(banner),
                    Style::default().add_modifier(Modifier::BOLD),
                )));
            }
            let title = if let Some(layout) = &state.graph_layout {
                for (idx, node) in layout.nodes.iter().take(20).enumerate() {
                    let selected = idx == state.graph_selected_idx;
                    let prefix = if selected { "> " } else { "  " };
                    let style = if selected {
                        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{prefix}• {} ({}) deg={} [{}, {}] bp",
                            scrub_tui_text(&node.title),
                            scrub_tui_text(&node.slug),
                            node.degree,
                            node.x_bp,
                            node.y_bp
                        ),
                        style,
                    )));
                }
                for edge in layout.edges.iter().take(12) {
                    if let (Some(src), Some(dst)) = (
                        layout.nodes.get(usize::from(edge.src_idx)),
                        layout.nodes.get(usize::from(edge.dst_idx)),
                    ) {
                        lines.push(Line::from(format!(
                            "  {} -> {}",
                            scrub_tui_text(&src.slug),
                            scrub_tui_text(&dst.slug)
                        )));
                    }
                }
                format!(
                    " Knowledge Graph ({} nodes, {} edges) ",
                    layout.nodes.len(),
                    layout.edges.len()
                )
            } else {
                lines.push(Line::from(
                    "Graph layout dormant. Run srx notes graph to populate.",
                ));
                " Knowledge Graph (dormant) ".to_owned()
            };
            lines.push(Line::from(""));
            lines.push(Line::from(
                "j/k:Select Enter:Open | /outliner | /srs | Esc:Back",
            ));
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(title)
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Outliner => {}
    }

    let wide = area.width >= TUI_OUTLINER_SIDEBAR_MIN_COLS;
    let (main_area, sidebar_area) = if wide {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    let grammar = match state.block_tree.grammar {
        DocumentGrammar::BulletOutliner => "Bullet",
        DocumentGrammar::ProseSections => "Prose",
        DocumentGrammar::OrgOutliner => "Org",
    };
    let dirty_mark = if state.dirty { "*" } else { "" };
    let mode_label = if state.editing_mode {
        "Edit"
    } else if state.raw_mode {
        "Raw"
    } else {
        "Live"
    };
    let title = format!(
        " Outliner: {}{} [{} | {}] ",
        if state.active_rel_path.is_empty() {
            "empty".to_owned()
        } else {
            scrub_tui_text(&state.active_rel_path)
        },
        dirty_mark,
        grammar,
        mode_label
    );

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(banner) = &state.status_banner {
        lines.push(Line::from(Span::styled(
            scrub_tui_text(banner),
            Style::default().add_modifier(Modifier::BOLD),
        )));
    }
    let ns_crumbs = state.active_namespace_breadcrumbs();
    if ns_crumbs.len() > 1 {
        let trail = ns_crumbs
            .iter()
            .map(|c| scrub_tui_text(&c.label))
            .collect::<Vec<_>>()
            .join(" / ");
        lines.push(Line::from(Span::styled(
            format!("Namespace: {trail}"),
            Style::default().add_modifier(Modifier::ITALIC),
        )));
    }
    if !state.block_tree.page_properties.is_empty() {
        let props = state
            .block_tree
            .page_properties
            .iter()
            .take(6)
            .map(|p| format!("{}:: {}", scrub_tui_text(&p.key), scrub_tui_text(&p.value)))
            .collect::<Vec<_>>()
            .join(" · ");
        lines.push(Line::from(props));
    }
    if let Some(z) = state.zoomed_block {
        lines.push(Line::from(Span::styled(
            format!("Zoom: block #{z} (Z/Esc to unzoom)"),
            Style::default().add_modifier(Modifier::BOLD),
        )));
    }
    if state.block_tree.blocks.is_empty() {
        lines.push(Line::from(
            "Empty page. Press i to start writing or Esc to return.",
        ));
    } else {
        let base_depth = state
            .zoomed_block
            .and_then(|z| state.block_tree.blocks.get(z))
            .map_or(0, |b| b.depth);
        for idx in state.visible_block_indices() {
            let block = &state.block_tree.blocks[idx];
            let collapsed = state.collapsed.contains(&idx);
            let focused = idx == state.focused_block;
            let raw_body = if focused && state.editing_mode {
                let s = block.content_range.start.0 as usize;
                let e = (block.content_range.end.0 as usize).min(state.source_text.len());
                let body = state.source_text.get(s..e).unwrap_or("");
                let mut cur = state.edit_cursor_byte.min(body.len());
                while cur > 0 && !body.is_char_boundary(cur) {
                    cur -= 1;
                }
                let mut with_caret = String::with_capacity(body.len() + 1);
                with_caret.push_str(&body[..cur]);
                with_caret.push('|');
                with_caret.push_str(&body[cur..]);
                with_caret
            } else {
                match live_preview_for_block(&state.source_text, block, focused, state.raw_mode) {
                    BlockPreview::Raw(s) => s.to_owned(),
                    BlockPreview::Rendered(spans) => spans_to_plain_with_context(
                        spans,
                        &state.macros,
                        &state.resolved_transclusions,
                    ),
                }
            };
            let text = scrub_tui_text(&raw_body);
            let rel_depth = block.depth.saturating_sub(base_depth).min(6);
            let indent = "  ".repeat(usize::from(rel_depth));
            let marker = if collapsed { "▸" } else { "•" };
            let prefix = if focused { "> " } else { "  " };
            let task_badge = match block.task_state {
                Some(srx_editor::outliner::TaskMarker::Todo)
                | Some(srx_editor::outliner::TaskMarker::Later) => "[ ] ",
                Some(srx_editor::outliner::TaskMarker::Doing)
                | Some(srx_editor::outliner::TaskMarker::Now) => "[~] ",
                Some(srx_editor::outliner::TaskMarker::Done) => "[x] ",
                Some(srx_editor::outliner::TaskMarker::Waiting) => "[!] ",
                Some(srx_editor::outliner::TaskMarker::Cancelled) => "[-] ",
                None => "",
            };
            let due_suffix = block
                .due_ns()
                .map(|ns| format!(" [due {}]", srx_editor::outliner::format_epoch_ns_ymd(ns)))
                .unwrap_or_default();
            let lb = srx_editor::outliner::parse_block_logbook(&state.source_text, block);
            let clock_suffix = if lb.active_clock_start.is_some() {
                " [⏱ running]".to_owned()
            } else if lb.total_seconds > 0 {
                format!(
                    " [⏱ {}]",
                    srx_editor::outliner::format_logbook_duration(lb.total_seconds)
                )
            } else {
                String::new()
            };
            let style = if focused {
                Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}{indent}{marker} {task_badge}{text}{due_suffix}{clock_suffix}"),
                style,
            )));
            if focused && state.editing_mode && state.is_completion_visible() {
                if let Some((_, _, cmds)) = state.active_slash_suggestions() {
                    let sel = state.completion_idx.min(cmds.len().saturating_sub(1));
                    let items: Vec<String> = cmds
                        .iter()
                        .take(5)
                        .enumerate()
                        .map(|(i, (cmd, _))| {
                            if i == sel {
                                format!(">/{cmd}")
                            } else {
                                format!("/{cmd}")
                            }
                        })
                        .collect();
                    lines.push(Line::from(format!(
                        "    {indent}[{}]",
                        scrub_tui_text(&items.join("  "))
                    )));
                } else if let Some((_, _, cands)) = state.active_wikilink_suggestions() {
                    let sel = state.completion_idx.min(cands.len().saturating_sub(1));
                    let items: Vec<String> = cands
                        .iter()
                        .take(5)
                        .enumerate()
                        .map(|(i, slug)| {
                            if i == sel {
                                format!(">[[{slug}]]")
                            } else {
                                format!("[[{slug}]]")
                            }
                        })
                        .collect();
                    lines.push(Line::from(format!(
                        "    {indent}[{}]",
                        scrub_tui_text(&items.join("  "))
                    )));
                } else if let Some((_, _, refs)) = state.active_block_ref_suggestions() {
                    let sel = state.completion_idx.min(refs.len().saturating_sub(1));
                    let items: Vec<String> = refs
                        .iter()
                        .take(5)
                        .enumerate()
                        .map(|(i, (uuid, prev))| {
                            if i == sel {
                                format!(">(({uuid})) {prev}")
                            } else {
                                format!("(({uuid}))")
                            }
                        })
                        .collect();
                    lines.push(Line::from(format!(
                        "    {indent}[{}]",
                        scrub_tui_text(&items.join("  "))
                    )));
                } else if let Some((_, _, tags)) = state.active_tag_suggestions() {
                    let sel = state.completion_idx.min(tags.len().saturating_sub(1));
                    let items: Vec<String> = tags
                        .iter()
                        .take(5)
                        .enumerate()
                        .map(|(i, tag)| {
                            if i == sel {
                                format!(">#{tag}")
                            } else {
                                format!("#{tag}")
                            }
                        })
                        .collect();
                    lines.push(Line::from(format!(
                        "    {indent}[{}]",
                        scrub_tui_text(&items.join("  "))
                    )));
                }
            }
            if let Some(callout) =
                srx_editor::outliner::parse_block_callout(&state.source_text, block)
            {
                lines.push(Line::from(format!(
                    "    {indent}[{}] {}",
                    callout.kind.label(),
                    scrub_tui_text(&callout.body)
                )));
            }
            for prop in &block.properties {
                lines.push(Line::from(format!(
                    "    {indent}[{}: {}]",
                    scrub_tui_text(&prop.key),
                    scrub_tui_text(&prop.value)
                )));
            }
        }
    }
    if let Some(qtitle) = &state.last_query_title {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Query: {} ({} rows)",
                scrub_tui_text(qtitle),
                state.last_query_rows.len()
            ),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        if state.query_table_mode && !state.last_query_rows.is_empty() {
            let table = state.format_last_query_table();
            for line in table.lines().take(12) {
                lines.push(Line::from(format!("  {line}")));
            }
        } else {
            for row in state.last_query_rows.iter().take(10) {
                lines.push(Line::from(format!(
                    "  [{}#{}] {}",
                    scrub_tui_text(&row.slug),
                    row.ord,
                    scrub_tui_text(&row.body_redacted)
                )));
            }
        }
    }
    lines.push(Line::from(""));
    let footer = if state.editing_mode {
        "EDIT: type text | /:Slash [[:Link Enter:Accept/Split Bksp:Del/Merge Tab/S-Tab:Indent Esc:Dismiss/Save"
    } else {
        "j/k:Move i:Edit o:New a:Sub w:Save Space:Task p:Prio K/J:Move u/U:Undo z:Zoom m:Journals l:Pages C/E:Fold [/]:Day </>:Hist H:Up f:Fav c:Clock y:Ref g:Follow P:Pin n:Unlinked b:Stack Esc:Back"
    };
    lines.push(Line::from(footer));

    let main_widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_type(crate::render::tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    !state.block_stack_modal_open,
                    ascii_only,
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(main_widget, main_area);

    if let Some(sb) = sidebar_area {
        let sb_widget = Paragraph::new(build_sidebar_lines(state))
            .block(
                Block::default()
                    .title(" BlockStack & Neighbors ")
                    .borders(Borders::ALL)
                    .border_type(crate::render::tui_border_type_for_morph(
                        app.morph_slider.active_profile,
                        false,
                        ascii_only,
                    )),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(sb_widget, sb);
    } else if state.block_stack_modal_open {
        let modal_w = area.width.saturating_sub(6).max(20);
        let modal_h = area.height.saturating_sub(4).max(8);
        let modal_area = Rect {
            x: area.x + area.width.saturating_sub(modal_w) / 2,
            y: area.y + area.height.saturating_sub(modal_h) / 2,
            width: modal_w,
            height: modal_h,
        };
        frame.render_widget(Clear, modal_area);
        let modal_widget = Paragraph::new(build_sidebar_lines(state))
            .block(
                Block::default()
                    .title(" BlockStack & Neighbors (b/Esc close) ")
                    .borders(Borders::ALL)
                    .border_type(crate::render::tui_border_type_for_morph(
                        app.morph_slider.active_profile,
                        true,
                        ascii_only,
                    )),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(modal_widget, modal_area);
    }
}

/// Partial update patch for `<vault_root>/.srx/logseq.toml` `[outliner]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuiVaultSettingsPatch {
    pub preferred_format: Option<String>,
    pub preferred_workflow: Option<String>,
    pub default_home: Option<Option<String>>,
    pub pages_dir: Option<String>,
    pub journals_dir: Option<String>,
}

/// Lists safe regular raster asset files inside `<vault_root>/assets/` (sorted, capped at `256`).
pub(crate) fn list_vault_assets(vault_root: &Path) -> Vec<(String, u64)> {
    let assets_dir = vault_root.join("assets");
    let Ok(meta) = std::fs::symlink_metadata(&assets_dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(&assets_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        if out.len() >= 256 {
            break;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if srx_editor::outliner::normalize_vault_asset_rel_path(&format!("assets/{name}")).is_none()
        {
            continue;
        }
        let Ok(fmeta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if fmeta.file_type().is_symlink()
            || !fmeta.file_type().is_file()
            || fmeta.len() > 10 * 1024 * 1024
        {
            continue;
        }
        out.push((name, fmeta.len()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use srx_editor::ByteOffset;

    #[test]
    fn ensure_default_document_drafts_absent_journal_on_empty_cas_baseline() {
        let mut st = TuiOutlinerState::default();
        st.ensure_default_document(None);
        // Dated local journal name, not a fixed `journals/today.md`.
        assert!(
            st.active_rel_path.starts_with("journals/") && st.active_rel_path.ends_with(".md"),
            "unexpected rel path: {}",
            st.active_rel_path
        );
        assert_ne!(st.active_rel_path, "journals/today.md");
        assert!(TuiOutlinerState::parse_journal_ymd(&st.active_rel_path).is_some());
        // Absent-file CAS baseline, so the first `save_to_daemon` does not conflict.
        assert_eq!(st.persisted_text_len, 0);
        assert_eq!(st.persisted_blake3, hash_text_blake3(""));
        // The starter text is an unsaved edit above the baseline.
        assert!(!st.source_text.is_empty());
        assert_ne!(st.source_blake3, st.persisted_blake3);
    }

    #[test]
    fn ensure_default_document_loads_existing_journal_from_disk() {
        let dir = std::env::temp_dir().join(format!("srx-tui-ensure-exist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let today = TuiOutlinerState::today_journal_rel_path(Some(&dir));
        let on_disk = "- Existing journal line\n";
        std::fs::create_dir_all(dir.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        std::fs::write(dir.join(&today), on_disk).unwrap_or_else(|e| panic!("write journal: {e}"));

        let mut st = TuiOutlinerState::default();
        st.ensure_default_document(Some(&dir));
        assert_eq!(st.active_rel_path, today);
        assert_eq!(st.source_text, on_disk);
        // Baseline equals the disk file, so a save without edits does not conflict.
        assert_eq!(st.persisted_blake3, hash_text_blake3(on_disk));
        assert_eq!(st.persisted_text_len, on_disk.len() as u64);
        assert!(!st.dirty);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_today_ymd_follows_the_user_local_calendar_day() {
        // 2026-12-29 20:00:00 UTC.
        let india_eve = unix_days_from_civil(2026, 12, 29) * 86_400 + 20 * 3_600;
        // India is UTC+5:30, so the user clock already shows 2026-12-30 01:30.
        assert_eq!(local_today_ymd(india_eve, 19_800), (2026, 12, 30));
        // The old UTC behavior (zero offset) returns the wrong, earlier day.
        assert_eq!(local_today_ymd(india_eve, 0), (2026, 12, 29));

        // 2026-12-30 05:00:00 UTC.
        let la_eve = unix_days_from_civil(2026, 12, 30) * 86_400 + 5 * 3_600;
        // Los Angeles is UTC-8, so the user clock still shows 2026-12-29 21:00.
        assert_eq!(local_today_ymd(la_eve, -28_800), (2026, 12, 29));
        assert_eq!(local_today_ymd(la_eve, 0), (2026, 12, 30));

        // Auckland summer time is UTC+13, one day ahead late in the evening.
        let nz_eve = unix_days_from_civil(2026, 12, 30) * 86_400 + 12 * 3_600;
        assert_eq!(local_today_ymd(nz_eve, 46_800), (2026, 12, 31));
        assert_eq!(local_today_ymd(nz_eve, 0), (2026, 12, 30));
    }

    fn render_text(app: &TuiApp, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
        terminal
            .draw(|f| render_outliner_pane(f, f.area(), app))
            .unwrap_or_else(|e| panic!("draw: {e}"));
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_side_by_side_at_120x36_and_modal_at_80x24() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner.load_document(
            "journals/2026_12_26.md",
            "- TODO Ship TUI outliner #core\n  - Nested note\n  owner:: dev\n",
        );
        app.outliner.block_stack.push_dedup(srx_kit::BlockStackRef {
            slug: "spec".to_owned(),
            rel_path: "pages/Spec.md".to_owned(),
            ord: 0,
            explicit_uuid: None,
            title: "Spec".to_owned(),
            preview_redacted: "Pinned ref".to_owned(),
        });

        let wide = render_text(&app, 120, 36);
        assert!(wide.contains("Outliner: journals/2026_12_26.md"));
        assert!(wide.contains("BlockStack & Neighbors"));
        assert!(wide.contains("Spec"));

        let narrow_closed = render_text(&app, 80, 24);
        assert!(narrow_closed.contains("Outliner: journals/2026_12_26.md"));
        assert!(!narrow_closed.contains("b/Esc close"));

        app.outliner.toggle_block_stack_modal();
        let narrow_open = render_text(&app, 80, 24);
        assert!(narrow_open.contains("b/Esc close"));
        assert!(narrow_open.contains("Pinned ref"));
    }

    #[test]
    fn task_toggle_indent_outdent_and_secret_pause_work() {
        let mut st = TuiOutlinerState::default();
        st.load_document("journals/today.md", "- TODO Write tests\n");
        assert!(st.toggle_task_current());
        assert!(st.source_text.contains("DONE") || st.source_text.contains("DOING"));
        assert!(st.indent_current());
        assert!(st.source_text.starts_with("  - "));
        assert!(st.outdent_current());
        assert!(st.source_text.starts_with("- "));

        let before = st.source_text.clone();
        let err = st.apply_text_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "ghp_1234567890abcdef1234567890abcdef1234 ".to_owned(),
        });
        assert!(err.is_err());
        assert!(st.status_banner.is_some());
        assert_eq!(st.source_text, before);
    }

    #[test]
    fn outliner_borders_morph_between_rounded_and_plain() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner
            .load_document("journals/morph.md", "- TODO Check border morph\n");

        app.morph_slider.active_profile = srx_proto::FidelityProfile::Optical;
        app.output_cap = OutputCapability::TrueColor;
        let full = render_text(&app, 120, 30);
        assert!(
            full.contains('╭'),
            "expected rounded corners for F5 Optical"
        );

        app.output_cap = OutputCapability::NoColor;
        let nocolor = render_text(&app, 120, 30);
        assert!(
            nocolor.contains('┌'),
            "expected plain corners for NoColor ASCII mode"
        );
        assert!(
            !nocolor.contains('╭'),
            "did not expect rounded corners in NoColor mode"
        );

        app.output_cap = OutputCapability::TrueColor;
        app.morph_slider.active_profile = srx_proto::FidelityProfile::Flat;
        let flat = render_text(&app, 120, 30);
        assert!(
            flat.contains('┌'),
            "expected plain corners for F2 Flat profile"
        );
        assert!(
            !flat.contains('╭'),
            "did not expect rounded corners for F2 Flat profile"
        );

        app.morph_slider.active_profile = srx_proto::FidelityProfile::Optical;
        app.outliner.toggle_block_stack_modal();
        let modal_full = render_text(&app, 80, 24);
        assert!(
            modal_full.contains('╭'),
            "expected rounded corners for F5 modal"
        );
    }

    #[test]
    fn open_note_ref_activates_tui_outliner_and_rejects_other_variants() {
        let mut st = TuiOutlinerState::default();
        assert!(!st.active);
        let note = srx_kit::SrxRefUri::Note {
            page: "journals/2026_12_26".to_owned(),
            block_id: Some("b-9".to_owned()),
        };
        let rel = st
            .open_note_ref(&note)
            .unwrap_or_else(|e| panic!("tui note ref failed: {e}"));
        assert_eq!(rel, "journals/2026_12_26.md");
        assert!(st.active);
        assert_eq!(st.active_slug, "2026_12_26");
        assert_eq!(
            st.status_banner.as_deref(),
            Some("Opened journals/2026_12_26.md#b-9")
        );

        let pty = srx_kit::SrxRefUri::Pty {
            session_id: "pty-1".to_owned(),
        };
        assert!(st.open_note_ref(&pty).is_err());
    }

    #[test]
    fn open_note_ref_reloads_target_instead_of_keeping_previous_buffer() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-note-ref-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::write(dir.join("pages/b.md"), "- B\n")
            .unwrap_or_else(|e| panic!("write pages/b.md: {e}"));
        let note_b = srx_kit::SrxRefUri::Note {
            page: "b".to_owned(),
            block_id: None,
        };

        // Vault root set: the target page loads from disk as a clean CAS baseline.
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/a.md", "- A\n");
        st.vault_root = Some(dir.clone());
        let rel = st
            .open_note_ref(&note_b)
            .unwrap_or_else(|e| panic!("open note b: {e}"));
        assert_eq!(rel, "pages/b.md");
        assert_eq!(st.active_rel_path, "pages/b.md");
        assert_eq!(st.source_text, "- B\n");
        assert!(!st.dirty);
        assert_eq!(st.persisted_text_len, 4);
        assert_eq!(st.persisted_blake3, hash_text_blake3("- B\n"));

        // Unsaved edits in the previous note are discarded, like `open_slug` and `/journal`.
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/a.md", "- A\n");
        st.vault_root = Some(dir.clone());
        st.enter_edit_mode();
        assert!(st.insert_char_in_focused_block('x'));
        assert!(st.dirty);
        st.open_note_ref(&note_b)
            .unwrap_or_else(|e| panic!("open note b from dirty buffer: {e}"));
        assert_eq!(st.source_text, "- B\n");
        assert!(!st.dirty);
        assert!(!st.editing_mode);
        assert_eq!(st.persisted_blake3, hash_text_blake3("- B\n"));

        // No vault root: the target opens as an empty buffer on an empty CAS baseline.
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/a.md", "- A\n");
        st.open_note_ref(&note_b)
            .unwrap_or_else(|e| panic!("open note b without vault: {e}"));
        assert_eq!(st.active_rel_path, "pages/b.md");
        assert!(st.source_text.is_empty());
        assert!(!st.dirty);
        assert_eq!(st.persisted_text_len, 0);
        assert_eq!(st.persisted_blake3, hash_text_blake3(""));

        // Same path: focus only, so the buffer and its unsaved edits stay.
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/b.md", "- B\n");
        st.vault_root = Some(dir.clone());
        st.enter_edit_mode();
        assert!(st.insert_char_in_focused_block('y'));
        let edited = st.source_text.clone();
        st.open_note_ref(&note_b)
            .unwrap_or_else(|e| panic!("open same note: {e}"));
        assert_eq!(st.source_text, edited);
        assert!(st.dirty);

        // Namespace slug: `a/b` resolves to `pages/a___b.md` and the block focus applies.
        let ns_text = "- One\n- Two\n  id:: blk-2\n";
        std::fs::write(dir.join("pages/a___b.md"), ns_text)
            .unwrap_or_else(|e| panic!("write pages/a___b.md: {e}"));
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/a.md", "- A\n");
        st.vault_root = Some(dir.clone());
        let note_ns = srx_kit::SrxRefUri::Note {
            page: "a/b".to_owned(),
            block_id: Some("blk-2".to_owned()),
        };
        let rel = st
            .open_note_ref(&note_ns)
            .unwrap_or_else(|e| panic!("open namespaced note: {e}"));
        assert_eq!(rel, "pages/a___b.md");
        assert_eq!(st.active_rel_path, "pages/a___b.md");
        assert_eq!(st.source_text, ns_text);
        assert!(!st.dirty);
        assert_eq!(st.persisted_blake3, hash_text_blake3(ns_text));
        assert_eq!(st.focused_block, 1);
        assert_eq!(
            st.status_banner.as_deref(),
            Some("Opened pages/a___b.md#blk-2")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_outliner_switches_between_srs_and_graph_modes() {
        let mut st = TuiOutlinerState::default();
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Outliner);
        st.view_mode = TuiOutlinerViewMode::Srs;
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Srs);
        st.view_mode = TuiOutlinerViewMode::Graph;
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Graph);
    }

    #[test]
    fn renders_srs_and_graph_views_at_80x24_and_120x30() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner.view_mode = TuiOutlinerViewMode::Srs;
        app.outliner.srs_due_total = 1;
        app.outliner.srs_cards = vec![srx_proto::SrsCardEntry {
            block_id: 7,
            slug: "sm2".to_owned(),
            rel_path: "pages/sm2.md".to_owned(),
            ord: 0,
            prompt_redacted: "Define ease factor".to_owned(),
            answer_redacted: String::new(),
            ease_bp: 2500,
            interval_days: 6,
            repetitions: 2,
            lapses: 0,
            due_epoch_s: 1_700_000_000,
            last_rating: None,
        }];
        let srs_80 = render_text(&app, 80, 24);
        assert!(srs_80.contains("SRS Review Queue (due 1)"));
        assert!(srs_80.contains("Define ease factor"));
        assert!(srs_80.contains("1:Again 2:Hard 3:Good 4:Easy"));

        app.outliner.view_mode = TuiOutlinerViewMode::Graph;
        app.outliner.graph_layout = Some(srx_proto::GraphForceLayoutResp {
            graph_rev: 3,
            iterations_run: 20,
            truncated: false,
            nodes: vec![
                srx_proto::GraphLayoutNode {
                    slug: "alpha".to_owned(),
                    title: "Alpha".to_owned(),
                    grammar: 0,
                    degree: 1,
                    x_bp: 1000,
                    y_bp: 2000,
                },
                srx_proto::GraphLayoutNode {
                    slug: "beta".to_owned(),
                    title: "Beta".to_owned(),
                    grammar: 1,
                    degree: 1,
                    x_bp: 8000,
                    y_bp: 7000,
                },
            ],
            edges: vec![srx_proto::GraphLayoutEdge {
                src_idx: 0,
                dst_idx: 1,
                kind: "page".to_owned(),
            }],
        });
        let graph_120 = render_text(&app, 120, 30);
        assert!(graph_120.contains("Knowledge Graph (2 nodes, 1 edges)"));
        assert!(graph_120.contains("Alpha (alpha)"));
        assert!(graph_120.contains("alpha -> beta"));
    }

    #[test]
    fn apply_v040_srs_and_graph_responses_updates_tui_state_and_selection() {
        let mut st = TuiOutlinerState::default();
        st.apply_srs_due_resp(srx_proto::SrsDueListResp {
            graph_rev: 2,
            due_total: 2,
            cards: vec![
                srx_proto::SrsCardEntry {
                    block_id: 1,
                    slug: "one".to_owned(),
                    rel_path: "pages/one.md".to_owned(),
                    ord: 0,
                    prompt_redacted: "Q1".to_owned(),
                    answer_redacted: String::new(),
                    ease_bp: 2500,
                    interval_days: 1,
                    repetitions: 0,
                    lapses: 0,
                    due_epoch_s: 1_700_000_000,
                    last_rating: None,
                },
                srx_proto::SrsCardEntry {
                    block_id: 2,
                    slug: "two".to_owned(),
                    rel_path: "pages/two.md".to_owned(),
                    ord: 0,
                    prompt_redacted: "Q2".to_owned(),
                    answer_redacted: String::new(),
                    ease_bp: 2500,
                    interval_days: 1,
                    repetitions: 0,
                    lapses: 0,
                    due_epoch_s: 1_700_000_000,
                    last_rating: None,
                },
            ],
            next_cursor: None,
            has_more: false,
            cas_overflow_digest: None,
        });
        assert_eq!(st.srs_due_total, 2);
        assert_eq!(st.selected_srs_idx, 0);
        st.select_next_srs_card();
        assert_eq!(st.selected_srs_idx, 1);
        st.select_prev_srs_card();
        assert_eq!(st.selected_srs_idx, 0);

        let mut reviewed = st.srs_cards[0].clone();
        reviewed.interval_days = 6;
        reviewed.repetitions = 1;
        reviewed.last_rating = Some(srx_proto::SrsRating::Good);
        st.apply_srs_review_resp(srx_proto::SrsRecordReviewResp {
            graph_rev: 3,
            card: reviewed,
        });
        assert_eq!(st.srs_cards[0].interval_days, 6);
        assert_eq!(st.selected_srs_idx, 1);
        assert!(
            st.status_banner
                .as_deref()
                .is_some_and(|s| s.contains("Reviewed 'one'"))
        );

        st.apply_graph_layout_resp(srx_proto::GraphForceLayoutResp {
            graph_rev: 3,
            iterations_run: 12,
            truncated: false,
            nodes: Vec::new(),
            edges: Vec::new(),
        });
        assert_eq!(st.graph_layout.as_ref().map(|l| l.graph_rev), Some(3));
    }

    #[test]
    fn tui_outliner_edit_split_merge_zoom_undo_and_ansi_bidi_scrub() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner.load_document_from_disk(
            "pages/demo.md",
            "- First [[arch]]\n  - Child note\n- Second\n",
        );

        assert_eq!(
            app.outliner.first_wikilink_in_focused().as_deref(),
            Some("arch")
        );
        assert!(app.outliner.pin_focused_to_block_stack());
        assert_eq!(app.outliner.block_stack.refs.len(), 1);

        assert!(app.outliner.cycle_priority_current());
        assert!(app.outliner.source_text.contains("[#A]"));
        assert!(app.outliner.undo());
        assert!(!app.outliner.source_text.contains("[#A]"));
        assert!(app.outliner.redo());
        assert!(app.outliner.source_text.contains("[#A]"));
        assert!(app.outliner.undo());

        // Zoom hides sibling blocks outside the focused subtree.
        assert!(app.outliner.toggle_zoom_current());
        assert_eq!(app.outliner.visible_block_indices(), vec![0, 1]);
        app.outliner.unzoom();
        assert_eq!(app.outliner.visible_block_indices(), vec![0, 1, 2]);

        // Move subtree down/up preserves child under First.
        assert!(app.outliner.move_subtree_down());
        assert!(app.outliner.source_text.starts_with("- Second"));
        assert!(app.outliner.move_subtree_up());
        assert!(app.outliner.source_text.starts_with("- First"));

        // Edit, split, and backspace-merge at col 0.
        app.outliner.focused_block = 0;
        app.outliner.enter_edit_mode();
        assert!(app.outliner.insert_char_in_focused_block('!'));
        assert!(app.outliner.split_or_insert_block());
        assert!(app.outliner.block_tree.blocks.len() >= 4);
        assert!(app.outliner.backspace_in_focused_block());
        app.outliner.exit_edit_mode();
        assert!(app.outliner.dirty);

        // Scrub ANSI CSI, OSC, and BiDi override characters in rendered output.
        let dirty = "\x1b[31mRed\x1b[0m \x1b]0;spoof\x07\u{202e}bidi";
        let clean = scrub_tui_text(dirty);
        assert_eq!(clean, "Red bidi");
        app.outliner.status_banner = Some(dirty.to_owned());
        let rendered = render_text(&app, 120, 30);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202e}'));
        assert!(rendered.contains("Red bidi"));
    }

    #[test]
    fn tui_vault_settings_workflow_org_and_journal_date_shift() {
        let dir = std::env::temp_dir().join(format!("srx-tui-logseq-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            r#"
[outliner]
journals_directory = "daily"
preferred_format = "org"
preferred_workflow = "now"
favorites = ["Arch", "Roadmap"]
"#,
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let mut st = TuiOutlinerState::default();
        st.sync_vault_settings(&dir);
        assert!(st.preferred_workflow_later);
        assert_eq!(st.favorites, vec!["Arch".to_owned(), "Roadmap".to_owned()]);
        let today = TuiOutlinerState::today_journal_rel_path(Some(&dir));
        assert!(today.starts_with("daily/") && today.ends_with(".org"));

        st.load_document_from_disk("daily/2024_02_28.org", "* Plain task\n");
        assert!(st.toggle_task_current());
        assert!(st.source_text.contains("LATER Plain task"));
        assert!(st.toggle_task_current());
        assert!(st.source_text.contains("NOW Plain task"));
        assert_eq!(
            st.journal_rel_path_shifted(Some(&dir), 1),
            "daily/2024_02_29.org"
        );
        assert_eq!(
            st.journal_rel_path_shifted(Some(&dir), -1),
            "daily/2024_02_27.org"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_focused_subtree_removes_block_and_children_with_undo() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk(
            "pages/Delete.md",
            "- Parent\n  - Child one\n  - Child two\n- Keep me\n",
        );
        st.focused_block = 0;
        assert!(st.delete_focused_subtree());
        assert!(!st.source_text.contains("Parent"));
        assert!(!st.source_text.contains("Child one"));
        assert!(st.source_text.contains("Keep me"));
        assert!(st.focused_block < st.block_tree.blocks.len());
        assert!(st.undo());
        assert!(st.source_text.contains("Parent"));
        assert!(st.source_text.contains("Child two"));
    }

    #[test]
    fn list_vault_templates_discovers_md_and_org_templates() {
        let dir = std::env::temp_dir().join(format!("srx-tui-tpl-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::create_dir_all(dir.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        std::fs::write(
            dir.join("pages/templates.md"),
            "- Standup\n  template:: standup\n  - Daily focus\n- Dup\n  template:: Standup\n  - Ignored dup\n",
        )
        .unwrap_or_else(|e| panic!("write md tpl: {e}"));
        std::fs::write(
            dir.join("journals/2026_12_28.org"),
            "* Meeting\n  :PROPERTIES:\n  :template: meeting\n  :END:\n  ** Agenda\n* Retro\n  template:: retro\n  ** Wins\n",
        )
        .unwrap_or_else(|e| panic!("write org tpl: {e}"));

        let templates = TuiOutlinerState::list_vault_templates(&dir);
        assert_eq!(templates, vec!["meeting".to_owned(), "standup".to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toggle_favorite_persists_and_syncs_default_home() {
        let dir = std::env::temp_dir().join(format!("srx-tui-fav-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"Home\"\npreferred_workflow = \"now\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let mut st = TuiOutlinerState::default();
        st.sync_vault_settings(&dir);
        assert_eq!(st.default_home.as_deref(), Some("Home"));
        st.load_document_from_disk("pages/Arch.md", "- Arch\n");
        let added = st
            .toggle_favorite_active_page(&dir)
            .unwrap_or_else(|e| panic!("toggle add: {e}"));
        assert!(added);
        assert!(st.favorites.iter().any(|f| f.eq_ignore_ascii_case("arch")));

        let raw = std::fs::read_to_string(dir.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("read logseq.toml: {e}"));
        assert!(raw.contains("default_home = \"Home\""));
        assert!(raw.contains("preferred_workflow = \"now\""));
        assert!(raw.contains("favorites = [\"arch\"]"));

        let mut reloaded = TuiOutlinerState::default();
        reloaded.sync_vault_settings(&dir);
        assert_eq!(reloaded.default_home.as_deref(), Some("Home"));
        assert_eq!(reloaded.favorites, vec!["arch".to_owned()]);

        let removed = st
            .toggle_favorite_active_page(&dir)
            .unwrap_or_else(|e| panic!("toggle remove: {e}"));
        assert!(!removed);
        assert!(st.favorites.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unfocused_cloze_block_is_masked_in_tui_render() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner
            .load_document_from_disk("pages/Cloze.md", "- Focus\n- Capital is {{cloze Paris}}\n");
        app.outliner.focused_block = 0;
        let rendered = render_text(&app, 120, 30);
        assert!(rendered.contains("[...]"), "rendered={rendered}");
        assert!(!rendered.contains("Paris"), "cloze leaked: {rendered}");
    }

    #[test]
    fn load_document_honors_collapsed_true_property() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk(
            "pages/fold.md",
            "- Parent\n  collapsed:: true\n  - Hidden child\n- Visible sibling\n",
        );
        assert!(st.collapsed.contains(&0));
        let vis = st.visible_block_indices();
        assert!(!vis.contains(&1), "hidden child must be collapsed: {vis:?}");
        assert!(vis.contains(&2));
    }

    #[test]
    fn toggle_collapse_persists_collapsed_property_with_undo() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/fold.md", "- Parent\n  - Hidden child\n");
        st.focused_block = 0;
        st.toggle_collapse();
        assert!(st.source_text.contains("collapsed:: true"));
        assert!(!st.visible_block_indices().contains(&1));

        st.toggle_collapse();
        assert!(!st.source_text.contains("collapsed:: true"));
        assert!(st.visible_block_indices().contains(&1));

        assert!(st.undo());
        assert!(st.source_text.contains("collapsed:: true"));
    }

    #[test]
    fn build_link_mention_patch_and_create_page_rel_path_enforce_safety() {
        let dir = std::env::temp_dir().join(format!("srx-tui-wave28-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::write(dir.join(".srx/vault.toml"), "version = 1\n");
        let _ = std::fs::write(dir.join("pages/src.md"), "- Discuss arch plan\n");

        let req = TuiOutlinerState::build_link_mention_patch(&dir, "pages/src.md", 0, "arch")
            .unwrap_or_else(|e| panic!("link patch: {e}"));
        assert_eq!(req.edits[0].replacement, "[[arch]]");

        let _ = std::fs::write(
            dir.join("pages/sec.md"),
            "- arch sk-ant-api03-1234567890abcdef1234567890abcdef\n",
        );
        assert!(
            TuiOutlinerState::build_link_mention_patch(&dir, "pages/sec.md", 0, "arch").is_err()
        );

        let mut st = TuiOutlinerState::default();
        assert_eq!(
            st.create_page_rel_path("Project/Spec").ok().as_deref(),
            Some("pages/project___spec.md")
        );
        let _ = std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\npages_directory = \"notes\"\npreferred_format = \"org\"\n",
        );
        st.vault_root = Some(dir.clone());
        assert_eq!(
            st.create_page_rel_path("Project/Spec").ok().as_deref(),
            Some("notes/project___spec.org")
        );
        assert!(st.create_page_rel_path("../bad").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fold_repro_state() -> TuiOutlinerState {
        let mut st = TuiOutlinerState::default();
        st.load_document(
            "pages/fold.md",
            "- Parent\n  - PChild\n- Target\n  - TChild\n- Last\n",
        );
        st
    }

    fn collapse_block(st: &mut TuiOutlinerState, idx: usize) {
        st.focused_block = idx;
        st.toggle_collapse();
        assert!(st.collapsed.contains(&idx));
    }

    #[test]
    fn build_rename_page_req_reads_titles_without_panic_on_non_ascii() {
        let cases: &[(&str, &str, &str)] = &[
            ("pages/plan.md", "# 2026年の計画\n- b\n", "plan"),
            ("pages/plan.md", "abcdef😀xyz\n", "plan"),
            ("pages/plan.md", "title:: Keep\n- b\n", "Keep"),
            ("pages/plan.org", "*あいうえお\n", "plan"),
            ("pages/plan.org", "#+title: Keep\n* b\n", "Keep"),
        ];
        for (rel, body, want) in cases {
            let mut st = TuiOutlinerState {
                vault_root: Some(PathBuf::from("/tmp/tui-rename-utf8")),
                ..Default::default()
            };
            st.load_document_from_disk(*rel, *body);
            let req = st
                .build_rename_page_req("Renamed")
                .unwrap_or_else(|e| panic!("rename req for {body:?}: {e}"));
            assert_eq!(req.old_title, *want, "old_title for {body:?}");
        }
    }

    #[test]
    fn fold_stays_on_target_after_delete_before() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 0;
        assert!(st.delete_focused_subtree());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2]);
    }

    #[test]
    fn fold_drops_when_collapsed_block_deleted() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 2;
        assert!(st.delete_focused_subtree());
        assert!(st.collapsed.is_empty());
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2]);
    }

    #[test]
    fn fold_follows_collapsed_block_moved_up() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 2;
        assert!(st.move_subtree_up());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2, 3, 4]);
    }

    #[test]
    fn fold_follows_collapsed_block_passed_by_move_down() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 0;
        assert!(st.move_subtree_down());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2, 3, 4]);
    }

    #[test]
    fn fold_follows_collapsed_block_moved_down() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 2;
        assert!(st.move_subtree_down());
        assert_eq!(st.collapsed, BTreeSet::from([3]));
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn fold_shifts_after_insert_before() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 0;
        assert!(st.insert_sibling_and_edit());
        assert_eq!(st.collapsed, BTreeSet::from([3]));
    }

    #[test]
    fn nested_folds_remap_after_delete_of_first() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 0);
        collapse_block(&mut st, 2);
        st.focused_block = 0;
        assert!(st.delete_focused_subtree());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2]);
    }

    #[test]
    fn nested_folds_follow_move() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 0);
        collapse_block(&mut st, 2);
        st.focused_block = 2;
        assert!(st.move_subtree_up());
        assert_eq!(st.collapsed, BTreeSet::from([0, 2]));
        assert_eq!(st.visible_block_indices(), vec![0, 2, 4]);
    }

    #[test]
    fn undo_and_redo_restore_fold_exactly() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        st.focused_block = 0;
        assert!(st.delete_focused_subtree());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert!(st.undo());
        assert_eq!(st.collapsed, BTreeSet::from([2]));
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 4]);
        assert!(st.redo());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2]);
    }

    #[test]
    fn typing_at_block_start_keeps_fold_in_prose() {
        // Regression from 601f9384c: remapping a byte-0 insertion dropped a prose fold.
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/p.md", "Hello world\n\nSecond para\n");
        assert_eq!(st.block_tree.grammar, DocumentGrammar::ProseSections);
        st.collapsed = BTreeSet::from([1]);
        st.focused_block = 1;
        st.enter_edit_mode();
        st.edit_cursor_byte = 0;
        assert!(st.insert_char_in_focused_block('x'));
        assert_eq!(st.source_text, "Hello world\n\nxSecond para\n");
        assert_eq!(st.collapsed, BTreeSet::from([1]), "{}", st.source_text);
    }

    #[test]
    fn fold_unchanged_for_edit_after_block() {
        let mut st = fold_repro_state();
        collapse_block(&mut st, 2);
        let end = st.source_text.len() as u64;
        assert!(
            st.apply_text_edit(TextEdit {
                range: ByteOffset(end)..ByteOffset(end),
                replacement: "- Appended\n".to_owned(),
            })
            .is_ok()
        );
        assert_eq!(st.collapsed, BTreeSet::from([2]));
    }

    #[test]
    fn zoom_follows_block_after_delete_before() {
        let mut st = fold_repro_state();
        st.focused_block = 2;
        assert!(st.toggle_zoom_current());
        assert_eq!(st.zoomed_block, Some(2));
        st.focused_block = 0;
        assert!(st.delete_focused_subtree());
        assert_eq!(st.zoomed_block, Some(0));
        assert!(st.undo());
        assert_eq!(st.zoomed_block, Some(2));
        assert!(st.redo());
        assert_eq!(st.zoomed_block, Some(0));
    }

    #[test]
    fn fold_survives_edits_of_the_folded_block() {
        type Edit = fn(&mut TuiOutlinerState) -> bool;
        let edits: [(&str, Edit); 5] = [
            ("indent", TuiOutlinerState::indent_current),
            ("task", TuiOutlinerState::toggle_task_current),
            ("priority", TuiOutlinerState::cycle_priority_current),
            ("insert sibling", TuiOutlinerState::insert_sibling_and_edit),
            ("type", |st| {
                st.enter_edit_mode();
                st.insert_char_in_focused_block('x')
            }),
        ];
        for (name, edit) in edits {
            let mut st = TuiOutlinerState::default();
            st.load_document("pages/Fold.md", "- A\n- B\n  - B1\n    - B2\n- C\n");
            st.collapsed = BTreeSet::from([1, 2]);
            st.focused_block = 1;
            assert!(edit(&mut st), "{name}");
            assert_eq!(
                st.collapsed,
                BTreeSet::from([1, 2]),
                "{name}: {}",
                st.source_text
            );
        }
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/Fold.md", "- A\n  - B\n    - B1\n- C\n");
        st.collapsed = BTreeSet::from([1]);
        st.focused_block = 1;
        assert!(st.outdent_current());
        assert_eq!(st.collapsed, BTreeSet::from([1]));
    }

    #[test]
    fn fold_follows_blocks_with_the_same_text() {
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/Fold.md", "- X\n- Todo\n  - a\n- Todo\n  - b\n");
        st.collapsed = BTreeSet::from([3]);
        st.focused_block = 0;
        assert!(st.move_subtree_down());
        assert_eq!(st.collapsed, BTreeSet::from([3]), "{}", st.source_text);
        assert!(st.undo());
        assert_eq!(st.collapsed, BTreeSet::from([3]));
    }

    #[test]
    fn fold_follows_same_header_on_move_down() {
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/Fold.md", "- Todo\n  - a\n- Todo\n  - b\n");
        st.collapsed = BTreeSet::from([0]);
        st.focused_block = 0;
        assert!(st.move_subtree_down());
        assert_eq!(st.collapsed, BTreeSet::from([2]), "{}", st.source_text);
    }

    #[test]
    fn fold_follows_same_header_on_move_up() {
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/Fold.md", "- Todo\n  - a\n- Todo\n  - b\n");
        st.collapsed = BTreeSet::from([2]);
        st.focused_block = 2;
        assert!(st.move_subtree_up());
        assert_eq!(st.collapsed, BTreeSet::from([0]), "{}", st.source_text);
    }

    #[test]
    fn fold_follows_same_subtree_on_move_down() {
        let mut st = TuiOutlinerState::default();
        st.load_document(
            "pages/Fold.md",
            "- Mon\n  - Tasks\n    - x\n- Tue\n  - Tasks\n    - y\n",
        );
        st.collapsed = BTreeSet::from([1]);
        st.focused_block = 0;
        assert!(st.move_subtree_down());
        assert_eq!(st.collapsed, BTreeSet::from([4]), "{}", st.source_text);
    }

    #[test]
    fn undo_moves_focus_off_hidden_block() {
        let mut st = fold_repro_state();
        st.focused_block = 0;
        st.toggle_collapse();
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        st.focused_block = 2;
        assert!(st.toggle_task_current());
        st.focused_block = 0;
        st.toggle_collapse();
        assert!(st.collapsed.is_empty());
        st.focused_block = 1;
        assert!(st.undo());
        assert_eq!(st.collapsed, BTreeSet::from([0]));
        assert!(
            st.visible_block_indices().contains(&st.focused_block),
            "focus {} hidden, visible {:?}",
            st.focused_block,
            st.visible_block_indices()
        );
        assert_eq!(st.focused_block, 0);
    }

    #[test]
    fn tui_ensure_uuid_and_logbook_clock_work_with_undo() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/work.md", "- TODO Profile parser\n");
        st.focused_block = 0;
        let r1 = st
            .ensure_focused_block_uuid()
            .unwrap_or_else(|e| panic!("uuid 1: {e}"));
        let r2 = st
            .ensure_focused_block_uuid()
            .unwrap_or_else(|e| panic!("uuid 2: {e}"));
        assert_eq!(r1, r2);
        assert!(st.source_text.contains("id:: "));

        assert_eq!(st.toggle_focused_block_clock(1_700_000_000), Ok(true));
        assert!(st.source_text.contains(":LOGBOOK:"));
        assert_eq!(st.toggle_focused_block_clock(1_700_000_600), Ok(false));
        assert!(st.source_text.contains("=> 00:10:00"));
        assert!(st.undo());
    }

    #[test]
    fn build_rename_page_req_validates_title_secrets_and_preserves_extension() {
        let mut st = TuiOutlinerState {
            vault_root: Some(PathBuf::from("/tmp/tui-rename-vault")),
            ..Default::default()
        };
        st.load_document_from_disk("pages/old.org", "#+TITLE: Old Org\n* Item\n");
        let req = st
            .build_rename_page_req("Project/New Org")
            .unwrap_or_else(|e| panic!("rename req: {e}"));
        assert_eq!(req.old_title, "Old Org");
        assert_eq!(req.new_rel_path, "pages/project___new org.org");
        assert!(
            st.build_rename_page_req("ghp_123456789012345678901234567890123456")
                .is_err()
        );
        st.load_document_from_disk("journals/2026_12_29.md", "- Today\n");
        assert!(st.build_rename_page_req("Renamed").is_err());
    }

    #[test]
    fn tui_planning_dates_properties_and_callouts_work_with_undo() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk(
            "pages/plan.md",
            "- TODO Ship Wave 31\n- #+BEGIN_WARNING\n  Verify CAS\n  #+END_WARNING\n",
        );
        st.focused_block = 0;
        assert!(
            st.set_focused_block_planning(
                srx_editor::outliner::PlanningKind::Deadline,
                Some("2026-12-31"),
                Some("+1m"),
            )
            .is_ok()
        );
        assert!(st.source_text.contains("DEADLINE: <2026-12-31 Thu +1m>"));
        assert!(st.set_focused_block_property("effort", Some("3h")).is_ok());
        assert!(st.source_text.contains("effort:: 3h"));
        assert!(st.undo());
        assert!(!st.source_text.contains("effort:: 3h"));
        let callout = st
            .block_tree
            .blocks
            .get(1)
            .and_then(|b| srx_editor::outliner::parse_block_callout(&st.source_text, b));
        assert_eq!(callout.map(|c| c.body), Some("Verify CAS".to_owned()));
    }

    #[test]
    fn tui_update_vault_settings_persists_and_preserves_favorites_and_blocks_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-settings-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        let _ = std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\nfavorites = [\"arch\"]\n",
        );
        let mut st = TuiOutlinerState::default();
        assert!(
            st.update_vault_settings(
                &dir,
                &TuiVaultSettingsPatch {
                    default_home: Some(Some("ghp_123456789012345678901234567890123456".to_owned())),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let updated = st
            .update_vault_settings(
                &dir,
                &TuiVaultSettingsPatch {
                    preferred_format: Some("org".to_owned()),
                    preferred_workflow: Some("now".to_owned()),
                    default_home: Some(Some("Home".to_owned())),
                    pages_dir: Some("notes".to_owned()),
                    journals_dir: Some("daily".to_owned()),
                },
            )
            .unwrap_or_else(|e| panic!("tui update settings: {e}"));
        assert_eq!(updated.preferred_format, "org");
        assert!(updated.preferred_workflow_later);
        assert_eq!(updated.default_home.as_deref(), Some("Home"));
        assert_eq!(updated.favorites, vec!["arch".to_owned()]);
        assert_eq!(st.default_home.as_deref(), Some("Home"));
        assert!(st.preferred_workflow_later);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_page_properties_and_math_spans_work() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/math.md", "- Formula $x^2$ and $$E=mc^2$$\n");
        let plain = spans_to_plain(&st.block_tree.blocks[0].spans);
        assert!(plain.contains("$x^2$"));
        assert!(plain.contains("$$E=mc^2$$"));
        assert!(
            st.set_page_property("tok", Some("ghp_123456789012345678901234567890123456"))
                .is_err()
        );
        assert!(st.set_page_property("alias", Some("mvp")).is_ok());
        assert!(st.source_text.starts_with("alias:: mvp\n"));
        assert!(st.set_page_property("alias", None).is_ok());
        assert!(!st.source_text.contains("alias::"));
    }

    #[test]
    fn build_delete_page_req_validates_non_journal_and_confirm() {
        let mut st = TuiOutlinerState {
            vault_root: Some(PathBuf::from("/tmp/tui-delete-vault")),
            ..TuiOutlinerState::default()
        };
        st.load_document_from_disk("journals/2026_12_29.md", "- Today\n");
        assert!(st.build_delete_page_req("2026_12_29").is_err());

        st.load_document_from_disk("pages/temp.md", "title:: Temp\n- Bye\n");
        assert!(st.build_delete_page_req("").is_err());
        assert!(st.build_delete_page_req("Temp\u{202e}").is_err());
        let req = st
            .build_delete_page_req("Temp")
            .unwrap_or_else(|e| panic!("tui delete req: {e}"));
        assert_eq!(req.rel_path, "pages/temp.md");
        assert_eq!(req.confirm_title, "Temp");
        assert_eq!(req.expected_blake3, st.persisted_blake3);
    }

    #[test]
    fn tui_macros_video_and_renderer_expand_persist_and_block_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-macros-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        let mut st = TuiOutlinerState::default();
        assert!(st.upsert_vault_macro(&dir, "video", Some("$1")).is_err());
        assert!(
            st.upsert_vault_macro(&dir, "bad", Some("<script>alert(1)</script>"))
                .is_err()
        );
        assert!(
            st.upsert_vault_macro(
                &dir,
                "leak",
                Some("ghp_123456789012345678901234567890123456")
            )
            .is_err()
        );
        let saved = st
            .upsert_vault_macro(&dir, "badge", Some("[$1] $2"))
            .unwrap_or_else(|e| panic!("tui upsert macro: {e}"));
        assert_eq!(
            saved.macros.get("badge").map(String::as_str),
            Some("[$1] $2")
        );
        assert_eq!(st.macros.get("badge").map(String::as_str), Some("[$1] $2"));
        st.load_document_from_disk(
            "pages/m.md",
            "- {{badge MVP, Ready}} {{video https://example.com/v.mp4}} {{renderer :toc}}\n",
        );
        let plain = spans_to_plain_with_macros(&st.block_tree.blocks[0].spans, &st.macros);
        assert!(plain.contains("[MVP] Ready"));
        assert!(plain.contains("[video: https://example.com/v.mp4]"));
        assert!(plain.contains("[renderer: :toc]"));
        let cleared = st
            .upsert_vault_macro(&dir, "badge", None)
            .unwrap_or_else(|e| panic!("tui delete macro: {e}"));
        assert!(cleared.macros.is_empty());
        assert!(st.macros.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_vault_assets_image_span_lists_and_ignores_svg_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-assets-{}-{}",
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
        #[cfg(unix)]
        {
            let outside = dir.join("outside.png");
            let _ = std::fs::write(&outside, png);
            let _ = std::os::unix::fs::symlink(&outside, assets.join("link.png"));
        }
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/a.md", "- ![Arch](../assets/diagram.png)\n");
        assert!(
            spans_to_plain_with_macros(&st.block_tree.blocks[0].spans, &st.macros)
                .contains("[image: Arch]")
        );
        let listed = list_vault_assets(&dir);
        assert_eq!(listed, vec![("diagram.png".to_owned(), png.len() as u64)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_zoom_breadcrumbs_and_insert_child_sibling_work_with_undo() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk("pages/z.md", "- Root\n  - Child\n- Sibling\n");
        assert!(st.zoom_to_block(Some(99)).is_err());
        assert!(st.zoom_to_block(Some(1)).is_ok());
        assert_eq!(st.zoomed_breadcrumb_indices(), vec![0, 1]);
        st.focused_block = 0;
        assert!(
            st.insert_block_with_text(true, "ghp_123456789012345678901234567890123456")
                .is_err()
        );
        let idx = st
            .insert_block_with_text(true, "Added")
            .unwrap_or_else(|e| panic!("tui insert child: {e}"));
        assert_eq!(idx, 2);
        assert_eq!(st.source_text, "- Root\n  - Child\n  - Added\n- Sibling\n");
        assert!(st.undo());
        assert_eq!(st.source_text, "- Root\n  - Child\n- Sibling\n");
    }

    #[test]
    fn tui_clean_export_respects_zoom_strips_metadata_and_blocks_secrets() {
        let mut st = TuiOutlinerState::default();
        st.load_document_from_disk(
            "pages/e.md",
            "- **Root**\n  id:: 11111111-2222-3333-4444-555555555555\n  collapsed:: true\n  - Child\n- Sibling\n",
        );
        let _ = st.zoom_to_block(Some(0));
        let exported = st
            .export_active_clean(CleanExportFormat::PlainText)
            .unwrap_or_else(|e| panic!("tui export: {e}"));
        assert!(exported.contains("- Root\n"));
        assert!(exported.contains("  - Child\n"));
        assert!(!exported.contains("id::"));
        assert!(!exported.contains("Sibling"));

        st.load_document_from_disk("pages/s.md", "- ghp_123456789012345678901234567890123456\n");
        assert!(st.export_active_clean(CleanExportFormat::Markdown).is_err());
    }

    #[test]
    fn tui_transclusions_resolve_block_and_page_embeds_and_redact_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-transclude-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(
            pages.join("tgt.md"),
            "alias:: t-alias\n- TuiShared\n  id:: t-1\n  - TuiChild\n",
        );
        let _ = std::fs::write(
            pages.join("sec.md"),
            "- ghp_123456789012345678901234567890123456\n  id:: t-sec\n",
        );
        let host = "- Ref ((t-1))\n- Emb {{embed ((t-1))}}\n- Page {{embed [[t-alias]]}}\n- Sec ((t-sec))\n";
        let _ = std::fs::write(pages.join("host.md"), host);
        let mut st = TuiOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        st.load_document_from_disk("pages/host.md", host);
        let r0 = spans_to_plain_with_context(
            &st.block_tree.blocks[0].spans,
            &st.macros,
            &st.resolved_transclusions,
        );
        let r1 = spans_to_plain_with_context(
            &st.block_tree.blocks[1].spans,
            &st.macros,
            &st.resolved_transclusions,
        );
        let r2 = spans_to_plain_with_context(
            &st.block_tree.blocks[2].spans,
            &st.macros,
            &st.resolved_transclusions,
        );
        let r3 = spans_to_plain_with_context(
            &st.block_tree.blocks[3].spans,
            &st.macros,
            &st.resolved_transclusions,
        );
        assert!(r0.contains("TuiShared"));
        assert!(r1.contains("TuiShared") && r1.contains("TuiChild"));
        assert!(r2.contains("TuiShared"));
        assert!(r3.contains(srx_editor::outliner::TRANSCLUSION_SECRET_REDACTED));
        assert!(!r3.contains("ghp_"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_query_table_mode_sorts_columns_and_renders_scrubbed_table() {
        let mut st = TuiOutlinerState {
            last_query_title: Some("(task TODO)".to_owned()),
            last_query_rows: vec![
                GraphQueryRow {
                    slug: "low".to_owned(),
                    rel_path: "pages/low.md".to_owned(),
                    ord: 1,
                    body_redacted: "\x1b[31mLow task".to_owned(),
                    task_state: Some("TODO".to_owned()),
                    priority: Some(3),
                    due_ns: None,
                    trust_rank: srx_proto::TrustRank::RepoUnverified,
                },
                GraphQueryRow {
                    slug: "high".to_owned(),
                    rel_path: "pages/high.md".to_owned(),
                    ord: 0,
                    body_redacted: "High | task".to_owned(),
                    task_state: Some("TODO".to_owned()),
                    priority: Some(1),
                    due_ns: None,
                    trust_rank: srx_proto::TrustRank::RepoUnverified,
                },
            ],
            ..Default::default()
        };
        assert!(st.toggle_query_table_mode());
        st.set_query_table_sort(
            Some(srx_editor::outliner::QueryTableColumn::Priority),
            false,
        );
        st.set_query_table_columns(vec![
            srx_editor::outliner::QueryTableColumn::Page,
            srx_editor::outliner::QueryTableColumn::Priority,
            srx_editor::outliner::QueryTableColumn::Block,
        ]);
        let table = st.format_last_query_table();
        assert!(table.contains("| Page | Priority | Block |"));
        assert!(table.contains("High \\| task"));
        assert!(!table.contains("\x1b[31m"));
        let high_pos = table.find("| high |").unwrap_or(usize::MAX);
        let low_pos = table.find("| low |").unwrap_or(0);
        assert!(high_pos < low_pos);
    }

    #[test]
    fn tui_alias_resolution_and_unlinked_mentions_skip_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-alias-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("canon.md"), "alias:: tui-alias\n- Canonical\n");
        let _ = std::fs::write(pages.join("ref.md"), "- Mentions tui-alias here\n");
        let _ = std::fs::write(
            pages.join("sec.md"),
            "- tui-alias ghp_123456789012345678901234567890123456\n",
        );
        let mut st = TuiOutlinerState::default();
        let opened = st
            .open_slug(&dir, "tui-alias")
            .unwrap_or_else(|e| panic!("tui alias open: {e}"));
        assert_eq!(opened, "pages/canon.md");
        assert_eq!(st.active_page_aliases(), vec!["tui-alias".to_owned()]);
        let hits = st.find_unlinked_alias_mentions();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].src_rel_path, "pages/ref.md");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_namespace_breadcrumbs_hierarchy_and_parent_navigation_work() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-ns-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("arch.md"), "- ArchRoot\n");
        let _ = std::fs::write(pages.join("arch___net.md"), "- ArchNet\n");
        let _ = std::fs::write(pages.join("arch___net___tls.md"), "- ArchTls\n");
        let mut st = TuiOutlinerState::default();
        let opened = st
            .open_slug(&dir, "arch/net/tls")
            .unwrap_or_else(|e| panic!("tui ns open: {e}"));
        assert_eq!(opened, "pages/arch___net___tls.md");
        let crumbs = st.active_namespace_breadcrumbs();
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[0].full_slug, "arch");
        let h = st.namespace_hierarchy(Some("arch"));
        assert_eq!(h.children.len(), 2);
        assert_eq!(
            st.open_namespace_parent(&dir).ok(),
            Some(Some("pages/arch___net.md".to_owned()))
        );
        assert_eq!(
            st.open_namespace_parent(&dir).ok(),
            Some(Some("pages/arch.md".to_owned()))
        );
        assert_eq!(st.open_namespace_parent(&dir).ok(), Some(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_render_shows_namespace_breadcrumbs_task_badges_and_sidebar_hierarchy() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-ux-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(
            pages.join("arch___net.md"),
            "alias:: anet\n- TODO Wire TLS\n",
        );
        let _ = std::fs::write(pages.join("arch___net___tls.md"), "- TLS child\n");
        let mut app = TuiApp::new();
        app.outliner.favorites.push("arch".to_owned());
        app.outliner
            .open_slug(&dir, "arch/net")
            .unwrap_or_else(|e| panic!("open arch/net: {e}"));
        let backend = TestBackend::new(120, 30);
        let mut terminal =
            ratatui::Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
        terminal
            .draw(|f| render_outliner_pane(f, f.area(), &app))
            .unwrap_or_else(|e| panic!("draw: {e}"));
        let rendered = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(rendered.contains("Namespace: arch / net"));
        assert!(rendered.contains("[ ]"));
        assert!(rendered.contains("Favorites"));
        assert!(rendered.contains("Hierarchy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_single_key_logseq_actions_clock_uuid_child_and_parent() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-w44-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("arch.md"), "- Root\n");
        let _ = std::fs::write(pages.join("arch___net.md"), "- Parent\n");
        let mut st = TuiOutlinerState::default();
        st.open_rel_path_or_starter(&dir, "pages/arch___net.md")
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert!(st.insert_block_with_text(true, "Sub").is_ok());
        assert!(st.source_text.contains("  - Sub"));
        assert!(st.insert_child_and_edit());
        assert!(st.editing_mode);
        st.editing_mode = false;
        st.focused_block = 0;
        let uuid_ref = st
            .ensure_focused_block_uuid()
            .unwrap_or_else(|e| panic!("uuid: {e}"));
        assert!(uuid_ref.starts_with("((") && uuid_ref.ends_with("))"));
        assert_eq!(
            st.toggle_focused_block_clock(1_700_000_000).ok(),
            Some(true)
        );
        assert!(st.source_text.contains(":LOGBOOK:"));
        assert_eq!(st.toggle_favorite_active_page(&dir).ok(), Some(true));
        assert_eq!(
            st.open_namespace_parent(&dir).ok(),
            Some(Some("pages/arch.md".to_owned()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_empty_enter_outdents_and_history_back_forward_work() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-w45-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("one.md"), "- First\n  - \n");
        let _ = std::fs::write(pages.join("two.md"), "- Second\n");
        let mut st = TuiOutlinerState::default();
        st.open_rel_path_or_starter(&dir, "pages/one.md")
            .unwrap_or_else(|e| panic!("open one: {e}"));
        st.focused_block = 1;
        st.edit_cursor_byte = 0;
        assert!(st.split_or_insert_block());
        assert_eq!(st.source_text, "- First\n- \n");

        st.open_rel_path_or_starter(&dir, "pages/two.md")
            .unwrap_or_else(|e| panic!("open two: {e}"));
        assert_eq!(
            st.recent_pages.first().map(String::as_str),
            Some("pages/two.md")
        );
        assert_eq!(st.go_back(&dir).ok(), Some(Some("pages/one.md".to_owned())));
        assert_eq!(
            st.go_forward(&dir).ok(),
            Some(Some("pages/two.md".to_owned()))
        );
        let sb = build_sidebar_lines(&st)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(sb.contains("Recent ("));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_edit_mode_slash_and_wikilink_completion_nav_and_dismiss_work() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-w46-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("alpha.md"), "- Alpha\n");
        let _ = std::fs::write(pages.join("beta.md"), "- Beta\n");

        let mut st = TuiOutlinerState::default();
        st.open_rel_path_or_starter(&dir, "pages/alpha.md")
            .unwrap_or_else(|e| panic!("open: {e}"));
        st.enter_edit_mode();
        st.source_text = "- /\n".to_owned();
        st.block_tree = parse_outliner("pages/alpha.md", true, &st.source_text);
        st.edit_cursor_byte = 1;
        assert!(st.is_completion_visible());
        assert!(st.move_completion_selection(1));
        assert_eq!(st.completion_idx, 1);
        assert!(st.dismiss_completion());
        assert!(!st.is_completion_visible());
        st.insert_char_in_focused_block('t');
        assert!(st.is_completion_visible());
        assert_eq!(st.completion_idx, 0);
        assert_eq!(st.accept_completion().ok(), Some(true));
        assert!(st.source_text.contains("TODO "));

        st.source_text = "- See [[be\n".to_owned();
        st.block_tree = parse_outliner("pages/alpha.md", true, &st.source_text);
        st.edit_cursor_byte = 8;
        assert!(st.is_completion_visible());
        assert_eq!(st.accept_completion().ok(), Some(true));
        assert!(st.source_text.contains("[[beta]]"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_all_pages_picker_fold_all_and_tag_completion_work() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-w47-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pages = dir.join("pages");
        let _ = std::fs::create_dir_all(&pages);
        let _ = std::fs::write(pages.join("zeta.md"), "- Root\n  - Mid\n    - Leaf\n");
        let _ = std::fs::write(pages.join("alpha.md"), "- Alpha #rust\n");

        let mut st = TuiOutlinerState {
            vault_root: Some(dir.clone()),
            favorites: vec!["zeta".to_owned()],
            ..Default::default()
        };
        st.open_rel_path_or_starter(&dir, "pages/zeta.md")
            .unwrap_or_else(|e| panic!("open: {e}"));
        st.focused_block = 2;
        st.collapse_all();
        assert!(st.collapsed.contains(&0));
        assert!(st.collapsed.contains(&1));
        assert_eq!(st.focused_block, 0);
        st.expand_all();
        assert!(st.collapsed.is_empty());

        let all = st.all_pages_catalog();
        assert_eq!(all.first().map(|e| e.0.as_str()), Some("zeta"));
        assert!(all[0].2);
        st.select_next_page();
        assert_eq!(
            st.selected_page_rel_path().as_deref(),
            Some("pages/alpha.md")
        );
        st.pages_only_favorites = true;
        assert_eq!(st.all_pages_catalog().len(), 1);
        st.pages_only_favorites = false;

        st.enter_edit_mode();
        st.source_text = "- Tag test #ru\n  - Existing #rust\n".to_owned();
        st.block_tree = parse_outliner("pages/zeta.md", true, &st.source_text);
        st.edit_cursor_byte = 12;
        let (_pos, q, cands) = st
            .active_tag_suggestions()
            .unwrap_or_else(|| panic!("expected tag suggestions"));
        assert_eq!(q, "ru");
        assert!(cands.iter().any(|t| t == "rust"));
        assert!(st.is_completion_visible());
        assert_eq!(st.accept_completion().ok(), Some(true));
        assert!(st.source_text.contains("#rust "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_journals_stream_and_block_ref_completion_work() {
        let dir = std::env::temp_dir().join(format!(
            "srx-tui-w48-{}",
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

        let mut st = TuiOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        let stream = st.recent_journals_stream(7);
        assert_eq!(stream.len(), 3);
        assert_eq!(stream[0].0, "2027_01_03");
        assert_eq!(stream[0].2, "[redacted secret]");
        assert_eq!(stream[1].0, "2027_01_02");
        st.select_next_journal();
        assert_eq!(
            st.selected_journal_rel_path().as_deref(),
            Some("journals/2027_01_02.md")
        );

        let doc = "- Ref ((abc\n- Target note\n  id:: abcdef12-3456-4789-8012-abcdef123456\n";
        st.load_document("pages/refs.md", doc);
        st.enter_edit_mode();
        st.focused_block = 0;
        st.edit_cursor_byte = 9;
        let (_pos, q, refs) = st
            .active_block_ref_suggestions()
            .unwrap_or_else(|| panic!("expected block ref suggestions"));
        assert_eq!(q, "abc");
        assert_eq!(refs[0].0, "abcdef12-3456-4789-8012-abcdef123456");
        assert!(st.is_completion_visible());
        assert_eq!(st.accept_completion().ok(), Some(true));
        assert!(
            st.source_text
                .contains("((abcdef12-3456-4789-8012-abcdef123456))")
        );

        st.source_text =
            format!("- Ref ((\n- Secret {tok}\n  id:: ffffffff-3456-4789-8012-ffffffffffff\n");
        st.block_tree = parse_outliner("pages/refs.md", true, &st.source_text);
        st.edit_cursor_byte = 6;
        let (_, _, sec_refs) = st
            .active_block_ref_suggestions()
            .unwrap_or_else(|| panic!("expected redacted ref"));
        assert_eq!(sec_refs[0].1, "[redacted secret]");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_inline_markup_wrapping_works() {
        let mut st = TuiOutlinerState::default();
        st.load_document("pages/wrap.md", "- hello world\n");
        st.enter_edit_mode();
        st.focused_block = 0;
        st.edit_cursor_byte = 5;
        assert_eq!(st.wrap_inline_markup_at_cursor("**", "**"), Ok(true));
        assert!(st.source_text.contains("**hello** world"));
        assert_eq!(st.edit_cursor_byte, 9);

        st.edit_cursor_byte = 12;
        assert_eq!(st.wrap_inline_markup_at_cursor("`", "`"), Ok(true));
        assert!(st.source_text.contains("**hello** `world`"));

        st.load_document("pages/empty.md", "- \n");
        st.enter_edit_mode();
        st.focused_block = 0;
        st.edit_cursor_byte = 0;
        assert_eq!(st.wrap_inline_markup_at_cursor("*", "*"), Ok(true));
        assert!(st.source_text.contains("**"));
        assert_eq!(st.edit_cursor_byte, 1);
    }
}
