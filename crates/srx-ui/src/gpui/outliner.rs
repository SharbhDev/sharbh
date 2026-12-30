//! Peer `MainStage` Outliner view (`PaneKind::DocsOutline`, `design/outliner.md` Wave 2B).
//!
//! Virtualizes dual-grammar `BlockTree` rendering via `FenwickHeightIndex`, renders static
//! click-to-focus embed cards (zero shell/PTY execution), caches flat queries (`<= 64` entries),
//! and pauses auto-save when `LinearSecretMatcher` flags a secret or `expected_blake3` conflicts.

use crate::gpui::tokens::{chrome_border_ref, morph_card_radius_px, morph_chip_radius_px, rgba8};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_editor::outliner::{
    BlockPreview, BlockTree, DocumentGrammar, InlineSpan, cycle_priority_edit, delete_subtree_edit,
    indent_subtree_edit, insert_sibling_block_edit, live_preview_for_block,
    merge_with_previous_block_edit, move_subtree_down_edit, move_subtree_up_edit,
    normalize_page_slug, outdent_subtree_edit, parse_outliner, split_block_edit, subtree_end_idx,
    toggle_task_with_workflow_edit,
};
use srx_editor::{ByteOffset, FenwickHeightIndex, TextEdit};
use srx_kit::{BlockStackRef, BlockStackState, NeighborTreeModel};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{DatalogResultPreset, GraphBacklinkHit, GraphQueryResp, GraphStatusResp};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Maximum cached flat `{{query ...}}` responses keyed by `(graph_rev, expr)`.
pub const MAX_OUTLINER_QUERY_CACHE: usize = 64;
/// Maximum cached resolved `((uuid))` / `[[page]]` embeds.
pub const MAX_OUTLINER_EMBED_CACHE: usize = 64;
/// Maximum undo/redo snapshots retained for outliner edits.
pub const MAX_OUTLINER_UNDO: usize = 64;
/// Maximum vault note file size loaded into the desktop outliner (`600 KiB`).
pub const MAX_OUTLINER_FILE_BYTES: u64 = 600 * 1024;

/// Active sub-tab displayed inside the GPUI peer Outliner stage (`v0.4.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DesktopOutlinerTab {
    #[default]
    Notes,
    Srs,
    Graph,
    Whiteboard,
}

/// One reversible outliner snapshot: document text plus fold and zoom view state.
#[derive(Debug, Clone)]
pub struct DesktopOutlinerUndoEntry {
    pub text: String,
    pub collapsed: BTreeSet<usize>,
    pub zoomed_block: Option<usize>,
}

/// State held by [`SharbhDesktopView`] for the peer Outliner view.
///
/// Starts dormant (`active: false`) so `ThreadFirst` cold-start spawns zero `srx-index` workers.
pub struct DesktopOutlinerState {
    pub active: bool,
    pub active_tab: DesktopOutlinerTab,
    pub vault_root: Option<PathBuf>,
    pub active_rel_path: String,
    pub active_slug: String,
    pub source_text: String,
    pub source_blake3: [u8; 32],
    pub persisted_blake3: [u8; 32],
    pub persisted_text_len: u64,
    pub block_tree: BlockTree,
    pub focused_block_idx: usize,
    pub cursor_byte_in_block: usize,
    pub dirty: bool,
    pub save_in_flight: bool,
    pub last_edit_at: Option<Instant>,
    pub undo_stack: Vec<DesktopOutlinerUndoEntry>,
    pub redo_stack: Vec<DesktopOutlinerUndoEntry>,
    pub zoomed_block_idx: Option<usize>,
    pub raw_source_mode: bool,
    pub collapsed_blocks: BTreeSet<usize>,
    pub heights: FenwickHeightIndex,
    pub block_stack: BlockStackState,
    pub neighbors: Option<NeighborTreeModel>,
    pub backlinks: Vec<GraphBacklinkHit>,
    pub include_unlinked_backlinks: bool,
    pub page_list: Vec<srx_proto::GraphPageSummary>,
    pub resolved_embeds: BTreeMap<String, srx_proto::GraphRefTarget>,
    pub pending_query_exprs: VecDeque<String>,
    pub pending_resolve_refs: VecDeque<String>,
    pub query_cache: BTreeMap<(u64, String), GraphQueryResp>,
    pub graph_status: Option<GraphStatusResp>,
    pub open_task_count: usize,
    pub auto_save_paused_reason: Option<String>,
    pub conflict_banner: Option<String>,
    pub last_error: Option<String>,
    pub embed_focus_target: Option<String>,
    pub srs_due_cards: Vec<srx_proto::SrsCardEntry>,
    pub srs_due_total: u64,
    pub selected_srs_idx: usize,
    pub srs_answer_revealed: bool,
    pub srs_last_rating_note: Option<String>,
    pub preferred_workflow_later: bool,
    pub favorites: Vec<String>,
    pub default_home: Option<String>,
    pub available_templates: Vec<String>,
    pub force_layout: Option<srx_proto::GraphForceLayoutResp>,
    pub selected_graph_node: Option<String>,
    pub active_whiteboard_slug: Option<String>,
    pub active_whiteboard_blake3: [u8; 32],
    pub active_whiteboard: Option<srx_kit::WhiteboardDocument>,
    pub selected_whiteboard_shape_id: Option<String>,
    pub whiteboard_zoom_pct: u16,
    pub active_pdf_stem: Option<String>,
    pub active_pdf_blake3: [u8; 32],
    pub active_pdf_annots: Option<srx_kit::PdfAnnotationSidecar>,
    pub pdf_page: u32,
    pub datalog_last_summary: Option<String>,
    pub datalog_query_input: String,
    pub datalog_preset: DatalogResultPreset,
    pub datalog_last_rows: Vec<srx_proto::GraphQueryRow>,
    pub datalog_last_diagnostic: Option<srx_proto::GraphQueryDiagnostic>,
    pub live_embed_opt_in: bool,
    pub active_live_embeds: usize,
}

impl Default for DesktopOutlinerState {
    fn default() -> Self {
        let empty = parse_outliner("", false, "");
        let empty_hash = *blake3::hash(b"").as_bytes();
        Self {
            active: false,
            active_tab: DesktopOutlinerTab::Notes,
            vault_root: None,
            active_rel_path: String::new(),
            active_slug: String::new(),
            source_text: String::new(),
            source_blake3: empty_hash,
            persisted_blake3: empty_hash,
            persisted_text_len: 0,
            block_tree: empty,
            focused_block_idx: 0,
            cursor_byte_in_block: 0,
            dirty: false,
            save_in_flight: false,
            last_edit_at: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            zoomed_block_idx: None,
            raw_source_mode: false,
            collapsed_blocks: BTreeSet::new(),
            heights: FenwickHeightIndex::new(0, 1),
            block_stack: BlockStackState::new(),
            neighbors: None,
            backlinks: Vec::new(),
            include_unlinked_backlinks: false,
            page_list: Vec::new(),
            resolved_embeds: BTreeMap::new(),
            pending_query_exprs: VecDeque::new(),
            pending_resolve_refs: VecDeque::new(),
            query_cache: BTreeMap::new(),
            graph_status: None,
            open_task_count: 0,
            auto_save_paused_reason: None,
            conflict_banner: None,
            last_error: None,
            embed_focus_target: None,
            srs_due_cards: Vec::new(),
            srs_due_total: 0,
            selected_srs_idx: 0,
            srs_answer_revealed: false,
            srs_last_rating_note: None,
            preferred_workflow_later: false,
            favorites: Vec::new(),
            default_home: None,
            available_templates: Vec::new(),
            force_layout: None,
            selected_graph_node: None,
            active_whiteboard_slug: None,
            active_whiteboard_blake3: empty_hash,
            active_whiteboard: None,
            selected_whiteboard_shape_id: None,
            whiteboard_zoom_pct: 100,
            active_pdf_stem: None,
            active_pdf_blake3: empty_hash,
            active_pdf_annots: None,
            pdf_page: 1,
            datalog_last_summary: None,
            datalog_query_input: String::new(),
            datalog_preset: DatalogResultPreset::Table,
            datalog_last_rows: Vec::new(),
            datalog_last_diagnostic: None,
            live_embed_opt_in: false,
            active_live_embeds: 0,
        }
    }
}

fn page_slug_from_rel_path(rel_path: &str) -> String {
    let trimmed = rel_path.replace('\\', "/");
    let without_dir = trimmed
        .strip_prefix("pages/")
        .or_else(|| trimmed.strip_prefix("journals/"))
        .unwrap_or(trimmed.as_str());
    let stem = without_dir
        .strip_suffix(".md")
        .or_else(|| without_dir.strip_suffix(".org"))
        .or_else(|| without_dir.strip_suffix(".MD"))
        .or_else(|| without_dir.strip_suffix(".ORG"))
        .unwrap_or(without_dir);
    normalize_page_slug(stem)
        .unwrap_or_else(|_| stem.rsplit('/').next().unwrap_or(stem).to_ascii_lowercase())
}

pub struct VaultOutlinerSettings {
    pub pages_dir: String,
    pub journals_dir: String,
    pub preferred_format: String,
    pub preferred_workflow_later: bool,
    pub favorites: Vec<String>,
    pub default_home: Option<String>,
}

impl Default for VaultOutlinerSettings {
    fn default() -> Self {
        Self {
            pages_dir: "pages".to_owned(),
            journals_dir: "journals".to_owned(),
            preferred_format: "markdown".to_owned(),
            preferred_workflow_later: false,
            favorites: Vec::new(),
            default_home: None,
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
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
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

pub(crate) fn read_configured_vault_settings(vault_root: Option<&Path>) -> VaultOutlinerSettings {
    let mut settings = VaultOutlinerSettings::default();
    let Some(root) = vault_root else {
        return settings;
    };
    let overlay_path = root.join(".srx").join("logseq.toml");
    let Ok(bytes) = srx_sys::read_regular_file_capped(&overlay_path, 64 * 1024, "logseq.toml")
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
            "default_home" => {
                settings.default_home = sanitize_overlay_page_name(val);
            }
            _ => {}
        }
    }
    settings
}

fn persist_favorites_overlay(vault_root: &Path, favorites: &[String]) -> Result<(), String> {
    let srx_dir = vault_root.join(".srx");
    if let Ok(meta) = std::fs::symlink_metadata(&srx_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("refusing non-directory or symlink .srx path".to_owned());
    }
    let confined = srx_sys::ensure_clean_dir(&srx_dir, "outliner config dir")
        .map_err(|e| format!("prepare .srx failed: {e}"))?;
    let cfg_path = srx_dir.join("logseq.toml");
    let existing = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
            }
            let bytes = srx_sys::read_regular_file_capped(&cfg_path, 64 * 1024, "outliner config")
                .map_err(|e| format!("read logseq.toml failed: {e}"))?;
            String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
    };

    let fav_line = format!(
        "favorites = [{}]",
        favorites
            .iter()
            .take(64)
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
    srx_sys::NativeFs
        .write_atomic_under(&confined, "logseq.toml", rendered.as_bytes())
        .map_err(|e| format!("write logseq.toml failed: {e}"))?;
    Ok(())
}

/// Partial update patch for `<vault_root>/.srx/logseq.toml` `[outliner]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultSettingsPatch {
    pub preferred_format: Option<String>,
    pub preferred_workflow: Option<String>,
    pub default_home: Option<Option<String>>,
    pub pages_dir: Option<String>,
    pub journals_dir: Option<String>,
}

fn is_valid_vault_dir_segment(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

impl DesktopOutlinerState {
    /// Atomically updates `<vault_root>/.srx/logseq.toml` `[outliner]` settings and resyncs state.
    pub fn update_vault_settings(
        &mut self,
        patch: &VaultSettingsPatch,
    ) -> Result<VaultOutlinerSettings, String> {
        let vault_root = self
            .vault_root
            .clone()
            .ok_or_else(|| "no active vault root".to_owned())?;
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
        if let Some(pd) = &patch.pages_dir {
            let t = pd.trim();
            if !is_valid_vault_dir_segment(t) {
                return Err("invalid pages_directory segment".to_owned());
            }
            updates.push(("pages_directory".to_owned(), Some(t.to_owned())));
        }
        if let Some(jd) = &patch.journals_dir {
            let t = jd.trim();
            if !is_valid_vault_dir_segment(t) {
                return Err("invalid journals_directory segment".to_owned());
            }
            updates.push(("journals_directory".to_owned(), Some(t.to_owned())));
        }

        let srx_dir = vault_root.join(".srx");
        if let Ok(meta) = std::fs::symlink_metadata(&srx_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err("refusing non-directory or symlink .srx path".to_owned());
        }
        let confined = srx_sys::ensure_clean_dir(&srx_dir, "outliner config dir")
            .map_err(|e| format!("prepare .srx failed: {e}"))?;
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
        srx_sys::NativeFs
            .write_atomic_under(&confined, "logseq.toml", rendered.as_bytes())
            .map_err(|e| format!("write logseq.toml failed: {e}"))?;
        self.sync_vault_settings();
        Ok(read_configured_vault_settings(Some(&vault_root)))
    }
}

#[allow(dead_code)]
fn read_configured_vault_dirs(vault_root: Option<&Path>) -> (String, String) {
    let settings = read_configured_vault_settings(vault_root);
    (settings.pages_dir, settings.journals_dir)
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

fn unix_days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

impl DesktopOutlinerState {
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

    /// Returns a journal path shifted by `delta_days` from the active journal date (or today).
    pub fn journal_rel_path_shifted(&self, delta_days: i64) -> String {
        let settings = read_configured_vault_settings(self.vault_root.as_deref());
        let ext = if settings.preferred_format == "org" {
            "org"
        } else {
            "md"
        };
        let base_days = Self::parse_journal_ymd(&self.active_rel_path)
            .map(|(y, m, d)| unix_days_from_civil(y, m, d))
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|dur| (dur.as_secs() as i64).div_euclid(86_400))
                    .unwrap_or(0)
            });
        let (y, m, d) = civil_ymd_from_unix_secs(base_days.saturating_add(delta_days) * 86_400);
        format!("{}/{y:04}_{m:02}_{d:02}.{ext}", settings.journals_dir)
    }
    /// Returns `true` only when `root` holds a regular non-symlink vault marker.
    pub fn is_marked_vault(root: &Path) -> bool {
        let srx_marker = root.join(".srx").join("vault.toml");
        let logseq_marker = root.join("logseq").join("config.edn");
        std::fs::symlink_metadata(&srx_marker).is_ok_and(|m| m.file_type().is_file())
            || std::fs::symlink_metadata(&logseq_marker).is_ok_and(|m| m.file_type().is_file())
    }

    /// Returns today's journal relative path (`journals/YYYY_MM_DD.{md|org}` or configured dir).
    pub fn today_journal_rel_path(vault_root: Option<&Path>) -> String {
        let settings = read_configured_vault_settings(vault_root);
        let ext = if settings.preferred_format == "org" {
            "org"
        } else {
            "md"
        };
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (y, m, d) = civil_ymd_from_unix_secs(secs);
        format!("{}/{y:04}_{m:02}_{d:02}.{ext}", settings.journals_dir)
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

    /// Resolves a slug via `page_list`, an existing candidate file, or the first candidate.
    pub(crate) fn resolve_slug_rel_path(&self, slug: &str) -> String {
        let norm = normalize_page_slug(slug).unwrap_or_else(|_| slug.trim().to_ascii_lowercase());
        if let Some(summary) = self
            .page_list
            .iter()
            .find(|p| p.slug.eq_ignore_ascii_case(&norm))
        {
            return summary.rel_path.clone();
        }
        let candidates = Self::slug_to_candidate_rel_paths(&norm, self.vault_root.as_deref());
        if let Some(root) = self.vault_root.as_deref()
            && let Some(hit) = candidates.iter().find(|cand| {
                std::fs::symlink_metadata(root.join(cand)).is_ok_and(|m| m.file_type().is_file())
            })
        {
            return hit.clone();
        }
        candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| format!("pages/{}.md", norm.replace('/', "___")))
    }

    /// Scans the active buffer and configured `pages_dir` (`<= 128` files) for unique template names.
    pub fn refresh_available_templates(&mut self) {
        let mut names = Vec::new();
        for tpl in srx_editor::outliner::extract_templates(&self.source_text, &self.block_tree) {
            if !names
                .iter()
                .any(|n: &String| n.eq_ignore_ascii_case(&tpl.name))
            {
                names.push(tpl.name);
            }
        }
        if let Some(root) = self.vault_root.clone() {
            let settings = read_configured_vault_settings(Some(&root));
            let pages_dir = root.join(&settings.pages_dir);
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
                    if let Ok(Some(text)) = Self::safe_read_vault_file(&root, &rel) {
                        let tree = parse_outliner(&rel, true, &text);
                        for tpl in srx_editor::outliner::extract_templates(&text, &tree) {
                            if names.len() >= 32 {
                                break;
                            }
                            if !names.iter().any(|n| n.eq_ignore_ascii_case(&tpl.name)) {
                                names.push(tpl.name);
                            }
                        }
                    }
                    if names.len() >= 32 {
                        break;
                    }
                }
            }
        }
        names.sort_by_key(|a| a.to_ascii_lowercase());
        self.available_templates = names;
    }

    /// Reads `<vault_root>/.srx/logseq.toml` and syncs workflow, default home, and favorites.
    pub fn sync_vault_settings(&mut self) {
        let settings = read_configured_vault_settings(self.vault_root.as_deref());
        self.preferred_workflow_later = settings.preferred_workflow_later;
        self.default_home = settings.default_home;
        let has_overlay = self.vault_root.as_deref().is_some_and(|root| {
            std::fs::symlink_metadata(root.join(".srx").join("logseq.toml"))
                .is_ok_and(|m| m.file_type().is_file())
        });
        if has_overlay {
            self.favorites = settings.favorites;
        } else {
            for fav in settings.favorites {
                if self.favorites.len() < 64
                    && !self.favorites.iter().any(|f| f.eq_ignore_ascii_case(&fav))
                {
                    self.favorites.push(fav);
                }
            }
        }
        self.refresh_available_templates();
    }

    /// Toggles `self.active_slug` in favorites (cap 64) and persists to `.srx/logseq.toml` when vaulted.
    pub fn toggle_favorite_active_page(&mut self) -> bool {
        let slug = self.active_slug.trim().to_owned();
        if slug.is_empty() {
            return false;
        }
        let added = if let Some(pos) = self
            .favorites
            .iter()
            .position(|f| f.eq_ignore_ascii_case(&slug))
        {
            self.favorites.remove(pos);
            false
        } else {
            if self.favorites.len() >= 64 {
                return false;
            }
            self.favorites.push(slug);
            true
        };
        if let Some(root) = self.vault_root.as_deref()
            && let Err(err) = persist_favorites_overlay(root, &self.favorites)
        {
            self.last_error = Some(err);
        }
        added
    }

    /// Safely reads a regular non-symlink vault file under `<= 600 KiB` cap.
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
        if meta.len() > MAX_OUTLINER_FILE_BYTES {
            return Err(format!(
                "file exceeds {MAX_OUTLINER_FILE_BYTES}-byte outliner limit"
            ));
        }
        let bytes =
            srx_sys::read_regular_file_capped(&candidate, MAX_OUTLINER_FILE_BYTES, "outliner page")
                .map_err(|e| format!("read failed: {e}"))?;
        let text = String::from_utf8(bytes).map_err(|e| format!("read failed: {e}"))?;
        Ok(Some(text))
    }

    fn parse_into_state(&mut self, rel: String, src: String) {
        let slug = page_slug_from_rel_path(&rel);
        let tree = parse_outliner(&rel, true, &src);
        let open_tasks = tree
            .blocks
            .iter()
            .filter(|b| {
                b.task_state.is_some_and(|t| {
                    matches!(
                        t.as_keyword(),
                        "TODO" | "DOING" | "NOW" | "LATER" | "WAITING"
                    )
                })
            })
            .count();
        self.source_blake3 = *blake3::hash(src.as_bytes()).as_bytes();
        self.active_rel_path = rel;
        self.active_slug = slug;
        self.source_text = src;
        self.block_tree = tree;
        self.open_task_count = open_tasks;
        self.focused_block_idx = self
            .focused_block_idx
            .min(self.block_tree.blocks.len().saturating_sub(1));
        self.clamp_cursor_to_focused_block();
        if let Some(z) = self.zoomed_block_idx
            && z >= self.block_tree.blocks.len()
        {
            self.zoomed_block_idx = None;
        }
        self.rebuild_heights();
    }

    fn clamp_cursor_to_focused_block(&mut self) {
        let Some(content) = self.focused_block_content() else {
            self.cursor_byte_in_block = 0;
            return;
        };
        let mut c = self.cursor_byte_in_block.min(content.len());
        while c > 0 && !content.is_char_boundary(c) {
            c -= 1;
        }
        self.cursor_byte_in_block = c;
    }

    /// Loads Markdown source into the dual-grammar `BlockTree` and refreshes `FenwickHeightIndex`.
    pub fn load_document(&mut self, rel_path: impl Into<String>, text: impl Into<String>) {
        let rel = rel_path.into();
        let src = text.into();
        let sync_persisted =
            !self.dirty && self.undo_stack.is_empty() && self.persisted_text_len == 0;
        self.parse_into_state(rel, src);
        if sync_persisted {
            self.persisted_blake3 = self.source_blake3;
            self.persisted_text_len = self.source_text.len() as u64;
        }
    }

    /// Loads a document from disk (or starter buffer for a new file) and resets CAS baseline.
    pub fn load_document_from_disk(
        &mut self,
        rel_path: impl Into<String>,
        text: impl Into<String>,
        exists_on_disk: bool,
    ) {
        let rel = rel_path.into();
        let src = text.into();
        self.parse_into_state(rel, src);
        if exists_on_disk {
            self.persisted_blake3 = self.source_blake3;
            self.persisted_text_len = self.source_text.len() as u64;
        } else {
            self.persisted_blake3 = *blake3::hash(b"").as_bytes();
            self.persisted_text_len = 0;
        }
        self.dirty = false;
        self.save_in_flight = false;
        self.last_edit_at = None;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.zoomed_block_idx = None;
        self.collapsed_blocks = srx_editor::outliner::initial_collapsed_indices(&self.block_tree);
        self.conflict_banner = None;
        self.auto_save_paused_reason = None;
        self.last_error = None;
        self.focused_block_idx = 0;
        self.cursor_byte_in_block = self.focused_block_content().map_or(0, str::len);
        self.rebuild_heights();
    }

    /// Returns the raw content slice of the currently focused block.
    pub fn focused_block_content(&self) -> Option<&str> {
        let block = self.block_tree.blocks.get(self.focused_block_idx)?;
        let s = block.content_range.start.0 as usize;
        let e = (block.content_range.end.0 as usize).min(self.source_text.len());
        self.source_text.get(s..e)
    }

    /// Focuses `idx` and positions the caret at the end of the block body.
    pub fn focus_block(&mut self, idx: usize) {
        if self.block_tree.blocks.is_empty() {
            self.focused_block_idx = 0;
            self.cursor_byte_in_block = 0;
            return;
        }
        self.focused_block_idx = idx.min(self.block_tree.blocks.len() - 1);
        self.cursor_byte_in_block = self.focused_block_content().map_or(0, str::len);
    }

    /// Returns visible block indices honoring `zoomed_block_idx` and `collapsed_blocks`.
    pub fn visible_block_indices(&self) -> Vec<usize> {
        let (start, end) = match self.zoomed_block_idx {
            Some(z) if z < self.block_tree.blocks.len() => {
                (z, subtree_end_idx(&self.block_tree, z))
            }
            _ => (0, self.block_tree.blocks.len()),
        };
        let mut out = Vec::with_capacity(end.saturating_sub(start));
        let mut hidden_below_depth: Option<u16> = None;
        for idx in start..end {
            let block = &self.block_tree.blocks[idx];
            if let Some(d) = hidden_below_depth {
                if block.depth > d {
                    continue;
                }
                hidden_below_depth = None;
            }
            out.push(idx);
            if self.collapsed_blocks.contains(&idx) {
                hidden_below_depth = Some(block.depth);
            }
        }
        out
    }

    /// Moves focus up or down across currently visible (non-collapsed, zoomed) blocks.
    pub fn move_focus_visible(&mut self, delta: isize) {
        let visible = self.visible_block_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.focused_block_idx)
            .unwrap_or(0);
        let next_pos = if delta < 0 {
            pos.saturating_sub(delta.unsigned_abs())
        } else {
            pos.saturating_add(delta as usize)
                .min(visible.len().saturating_sub(1))
        };
        self.focus_block(visible[next_pos]);
    }

    /// Moves the caret inside the focused block by `delta_chars`.
    pub fn move_cursor_in_block(&mut self, delta_chars: isize) {
        let Some(content) = self.focused_block_content() else {
            self.cursor_byte_in_block = 0;
            return;
        };
        let cur = self.cursor_byte_in_block.min(content.len());
        if delta_chars < 0 {
            let mut pos = cur;
            for _ in 0..delta_chars.unsigned_abs() {
                if pos == 0 {
                    break;
                }
                if let Some((prev, _)) = content[..pos].char_indices().next_back() {
                    pos = prev;
                } else {
                    pos = 0;
                }
            }
            self.cursor_byte_in_block = pos;
        } else {
            let mut pos = cur;
            for _ in 0..(delta_chars as usize) {
                if pos >= content.len() {
                    break;
                }
                if let Some(ch) = content[pos..].chars().next() {
                    pos += ch.len_utf8();
                } else {
                    break;
                }
            }
            self.cursor_byte_in_block = pos;
        }
    }

    pub fn move_cursor_home(&mut self) {
        self.cursor_byte_in_block = 0;
    }

    pub fn move_cursor_end(&mut self) {
        self.cursor_byte_in_block = self.focused_block_content().map_or(0, str::len);
    }

    /// Rebuilds per-block heights (`0` for descendants of a collapsed block, `1` otherwise).
    pub fn rebuild_heights(&mut self) {
        let mut hidden_below_depth: Option<u16> = None;
        let mut heights = Vec::with_capacity(self.block_tree.blocks.len());
        for (idx, block) in self.block_tree.blocks.iter().enumerate() {
            if let Some(d) = hidden_below_depth {
                if block.depth > d {
                    heights.push(0);
                    continue;
                }
                hidden_below_depth = None;
            }
            heights.push(1);
            if self.collapsed_blocks.contains(&idx) {
                hidden_below_depth = Some(block.depth);
            }
        }
        self.heights.rebuild_from_heights(&heights);
    }

    /// Toggles collapse state on block `idx` and updates `FenwickHeightIndex`.
    pub fn toggle_collapse(&mut self, idx: usize) {
        if idx >= self.block_tree.blocks.len() {
            return;
        }
        if !self.collapsed_blocks.remove(&idx) {
            self.collapsed_blocks.insert(idx);
        }
        self.rebuild_heights();
    }

    /// Toggles persistent `collapsed:: true` property on `idx` (falling back to session fold for prose).
    pub fn toggle_collapse_persisted(&mut self, idx: usize) -> Result<bool, String> {
        if idx >= self.block_tree.blocks.len() {
            return Ok(false);
        }
        if let Some(edit) = srx_editor::outliner::toggle_collapsed_property_edit(
            &self.source_text,
            &self.block_tree,
            idx,
        ) {
            self.apply_outliner_edit(edit)?;
            self.collapsed_blocks =
                srx_editor::outliner::initial_collapsed_indices(&self.block_tree);
            self.rebuild_heights();
            Ok(self.collapsed_blocks.contains(&idx))
        } else {
            self.toggle_collapse(idx);
            Ok(self.collapsed_blocks.contains(&idx))
        }
    }

    /// Builds a CAS `OutlinerPatchFileReq` wrapping an unlinked mention inside `src_rel_path`.
    pub fn build_link_mention_patch(
        &self,
        src_rel_path: &str,
        block_idx: usize,
        target: &str,
    ) -> Result<srx_proto::OutlinerPatchFileReq, String> {
        let vault_root = self
            .vault_root
            .as_deref()
            .ok_or_else(|| "no active vault root".to_owned())?;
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
        Ok(srx_proto::OutlinerPatchFileReq {
            vault_root: vault_root.display().to_string(),
            rel_path: src_rel_path.to_owned(),
            expected_blake3: digest,
            edits: vec![srx_proto::OutlinerPatchOp {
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
        let norm_slug = normalize_page_slug(trimmed)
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
            .get(self.focused_block_idx)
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
            self.focused_block_idx,
            salt_ns,
        );
        let edit = srx_editor::outliner::ensure_block_uuid_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block_idx,
            &uuid,
        )
        .ok_or_else(|| "block UUID unavailable on this document".to_owned())?;
        self.apply_outliner_edit(edit)?;
        Ok(format!("(({uuid}))"))
    }

    /// Starts or stops a `:LOGBOOK:` `CLOCK:` entry on the focused block.
    pub fn toggle_focused_block_clock(&mut self, now_unix_secs: i64) -> Result<bool, String> {
        let edit = srx_editor::outliner::toggle_block_clock_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block_idx,
            now_unix_secs,
        )
        .ok_or_else(|| "clock unavailable on this block".to_owned())?;
        self.apply_outliner_edit(edit)?;
        Ok(self
            .block_tree
            .blocks
            .get(self.focused_block_idx)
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
            self.focused_block_idx,
            kind,
            date_ymd,
            repeater,
        )
        .ok_or_else(|| "invalid planning date, repeater, or block".to_owned())?;
        self.apply_outliner_edit(edit)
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
            self.focused_block_idx,
            key,
            value,
        )
        .ok_or_else(|| "invalid property key, value, or block".to_owned())?;
        self.apply_outliner_edit(edit)
    }

    /// Upserts or deletes a page-level property (`key:: value` or Org `#+KEY: value`).
    pub fn set_page_property(&mut self, key: &str, value: Option<&str>) -> Result<(), String> {
        let matcher = LinearSecretMatcher::default();
        if matches!(
            matcher.scan(key.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || value
            .is_some_and(|v| matches!(matcher.scan(v.as_bytes()), ScrubStatus::SecretFound { .. }))
        {
            return Err("secret detected in page property; blocked".to_owned());
        }
        let edit = srx_editor::outliner::set_page_property_edit(
            &self.source_text,
            &self.block_tree,
            key,
            value,
        )
        .ok_or_else(|| "invalid page property key or value".to_owned())?;
        self.apply_outliner_edit(edit)
    }

    /// Zooms the view into block `idx`'s subtree.
    pub fn zoom_to_block(&mut self, idx: usize) {
        if idx < self.block_tree.blocks.len() {
            self.zoomed_block_idx = Some(idx);
            self.focus_block(idx);
        }
    }

    /// Resets zoom to the full page root.
    pub fn unzoom(&mut self) {
        self.zoomed_block_idx = None;
    }

    /// Applies a UTF-8 byte-range edit while preserving `persisted_blake3` for CAS save.
    pub fn apply_outliner_edit(&mut self, edit: TextEdit) -> Result<(), String> {
        self.apply_outliner_edit_inner(edit, None)
    }

    /// Applies an edit and remaps folds and zoom. `swap` names two adjacent
    /// block-index spans `(first, mid, last)` that a subtree move swaps.
    fn apply_outliner_edit_inner(
        &mut self,
        edit: TextEdit,
        swap: Option<(usize, usize, usize)>,
    ) -> Result<(), String> {
        let start = edit.range.start.0 as usize;
        let end = edit.range.end.0 as usize;
        if start > end || end > self.source_text.len() {
            return Err("outliner edit byte range out of bounds".to_owned());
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
            self.auto_save_paused_reason =
                Some("Secret detected; auto-save paused until removed.".to_owned());
            return Err("secret_detected".to_owned());
        }
        let old_tree = self.block_tree.clone();
        let old_collapsed = self.collapsed_blocks.clone();
        let old_zoomed = self.zoomed_block_idx;
        if self.undo_stack.len() >= MAX_OUTLINER_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(self.undo_entry());
        self.redo_stack.clear();
        self.auto_save_paused_reason = None;
        self.conflict_banner = None;
        self.last_error = None;
        let rel = self.active_rel_path.clone();
        self.parse_into_state(rel, next);
        self.collapsed_blocks = old_collapsed
            .iter()
            .filter_map(|&idx| {
                Self::remap_view_index(swap, &old_tree, &self.block_tree, &edit, idx)
            })
            .collect();
        self.zoomed_block_idx = old_zoomed
            .and_then(|z| Self::remap_view_index(swap, &old_tree, &self.block_tree, &edit, z));
        self.rebuild_heights();
        self.dirty = self.source_blake3 != self.persisted_blake3;
        self.last_edit_at = Some(Instant::now());
        Ok(())
    }

    /// Maps one fold or zoom index across the reparse that `apply_outliner_edit_inner` ran.
    ///
    /// A move passes the two swapped half-open block-index spans as `swap`, named
    /// `(first, mid, last)` for `[first, mid)` and `[mid, last)`. Every other edit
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
            self.focused_block_idx = 0;
            self.clamp_cursor_to_focused_block();
            return;
        };
        if visible.contains(&self.focused_block_idx) {
            return;
        }
        let mut cur = self.focused_block_idx;
        while let Some(parent) = self.block_tree.blocks.get(cur).and_then(|b| b.parent) {
            cur = parent;
            if visible.contains(&cur) {
                self.focused_block_idx = cur;
                self.clamp_cursor_to_focused_block();
                return;
            }
        }
        self.focused_block_idx = self
            .zoomed_block_idx
            .filter(|z| visible.contains(z))
            .unwrap_or(first);
        self.clamp_cursor_to_focused_block();
    }

    /// Inserts UTF-8 text at the caret inside the focused block.
    pub fn insert_text_in_focused_block(&mut self, text: &str) -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        let Some(block) = self.block_tree.blocks.get(self.focused_block_idx) else {
            let edit = TextEdit {
                range: ByteOffset(self.source_text.len() as u64)
                    ..ByteOffset(self.source_text.len() as u64),
                replacement: format!("- {text}\n"),
            };
            self.apply_outliner_edit(edit)?;
            self.focus_block(0);
            return Ok(());
        };
        let abs = (block.content_range.start.0 as usize)
            .saturating_add(self.cursor_byte_in_block)
            .min(block.content_range.end.0 as usize);
        let edit = TextEdit {
            range: ByteOffset(abs as u64)..ByteOffset(abs as u64),
            replacement: text.to_owned(),
        };
        self.apply_outliner_edit(edit)?;
        self.cursor_byte_in_block = self.cursor_byte_in_block.saturating_add(text.len());
        self.clamp_cursor_to_focused_block();
        Ok(())
    }

    /// Deletes the previous char in the focused block, or merges with the previous block at byte 0.
    pub fn backspace_in_focused_block(&mut self) -> Result<(), String> {
        if self.block_tree.blocks.is_empty() {
            return Ok(());
        }
        if self.cursor_byte_in_block == 0 {
            if self.focused_block_idx == 0 {
                return Ok(());
            }
            let prev_idx = self.focused_block_idx - 1;
            let prev_len = self.block_tree.blocks.get(prev_idx).map_or(0, |b| {
                (b.content_range
                    .end
                    .0
                    .saturating_sub(b.content_range.start.0)) as usize
            });
            let Some(edit) = merge_with_previous_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block_idx,
            ) else {
                return Ok(());
            };
            self.apply_outliner_edit(edit)?;
            self.focused_block_idx = prev_idx;
            self.cursor_byte_in_block = prev_len;
            self.clamp_cursor_to_focused_block();
            return Ok(());
        }
        let block = &self.block_tree.blocks[self.focused_block_idx];
        let b_start = block.content_range.start.0 as usize;
        let b_end = (block.content_range.end.0 as usize).min(self.source_text.len());
        let body = &self.source_text[b_start..b_end];
        let cur = self.cursor_byte_in_block.min(body.len());
        let Some((prev_off, _)) = body[..cur].char_indices().next_back() else {
            return Ok(());
        };
        let edit = TextEdit {
            range: ByteOffset((b_start + prev_off) as u64)..ByteOffset((b_start + cur) as u64),
            replacement: String::new(),
        };
        self.apply_outliner_edit(edit)?;
        self.cursor_byte_in_block = prev_off;
        self.clamp_cursor_to_focused_block();
        Ok(())
    }

    /// Deletes the next char after the caret inside the focused block.
    pub fn delete_in_focused_block(&mut self) -> Result<(), String> {
        let Some(block) = self.block_tree.blocks.get(self.focused_block_idx) else {
            return Ok(());
        };
        let b_start = block.content_range.start.0 as usize;
        let b_end = (block.content_range.end.0 as usize).min(self.source_text.len());
        let body = &self.source_text[b_start..b_end];
        let cur = self.cursor_byte_in_block.min(body.len());
        let Some(ch) = body[cur..].chars().next() else {
            return Ok(());
        };
        let edit = TextEdit {
            range: ByteOffset((b_start + cur) as u64)
                ..ByteOffset((b_start + cur + ch.len_utf8()) as u64),
            replacement: String::new(),
        };
        self.apply_outliner_edit(edit)?;
        self.clamp_cursor_to_focused_block();
        Ok(())
    }

    /// Splits the focused block at the caret (or inserts a sibling bullet at end of body).
    pub fn split_or_insert_block(&mut self) -> Result<(), String> {
        let Some(block) = self.block_tree.blocks.get(self.focused_block_idx) else {
            return self.insert_text_in_focused_block("");
        };
        let body_len = (block
            .content_range
            .end
            .0
            .saturating_sub(block.content_range.start.0)) as usize;
        let next_idx = self.focused_block_idx + 1;
        let edit = if self.cursor_byte_in_block < body_len {
            split_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block_idx,
                self.cursor_byte_in_block,
            )
        } else {
            insert_sibling_block_edit(
                &self.source_text,
                &self.block_tree,
                self.focused_block_idx,
                "",
            )
        };
        if let Some(e) = edit {
            self.apply_outliner_edit(e)?;
            self.focused_block_idx = next_idx.min(self.block_tree.blocks.len().saturating_sub(1));
            self.cursor_byte_in_block = 0;
        }
        Ok(())
    }

    pub fn indent_focused_subtree(&mut self) -> Result<(), String> {
        if let Some(e) =
            indent_subtree_edit(&self.source_text, &self.block_tree, self.focused_block_idx)
        {
            self.apply_outliner_edit(e)?;
        }
        Ok(())
    }

    pub fn outdent_focused_subtree(&mut self) -> Result<(), String> {
        if let Some(e) =
            outdent_subtree_edit(&self.source_text, &self.block_tree, self.focused_block_idx)
        {
            self.apply_outliner_edit(e)?;
        }
        Ok(())
    }

    pub fn move_focused_subtree_up(&mut self) -> Result<(), String> {
        let idx = self.focused_block_idx;
        let Some(cur) = self.block_tree.blocks.get(idx) else {
            return Ok(());
        };
        let depth = cur.depth;
        let mut prev_sib = None;
        let mut p = idx;
        while p > 0 {
            p -= 1;
            let d = self.block_tree.blocks[p].depth;
            if d < depth {
                break;
            }
            if d == depth {
                prev_sib = Some(p);
                break;
            }
        }
        if let Some(e) = move_subtree_up_edit(&self.source_text, &self.block_tree, idx) {
            let swap = prev_sib.map(|target| (target, idx, subtree_end_idx(&self.block_tree, idx)));
            self.apply_outliner_edit_inner(e, swap)?;
            if let Some(target) = prev_sib {
                self.focused_block_idx = target;
            }
        }
        Ok(())
    }

    pub fn move_focused_subtree_down(&mut self) -> Result<(), String> {
        let idx = self.focused_block_idx;
        let Some(cur) = self.block_tree.blocks.get(idx) else {
            return Ok(());
        };
        let next_sib = subtree_end_idx(&self.block_tree, idx);
        let next_len = self
            .block_tree
            .blocks
            .get(next_sib)
            .filter(|b| b.depth == cur.depth)
            .map(|_| subtree_end_idx(&self.block_tree, next_sib) - next_sib);
        if let Some(e) = move_subtree_down_edit(&self.source_text, &self.block_tree, idx) {
            let swap =
                next_len.map(|_| (idx, next_sib, subtree_end_idx(&self.block_tree, next_sib)));
            self.apply_outliner_edit_inner(e, swap)?;
            if let Some(nlen) = next_len {
                self.focused_block_idx =
                    (idx + nlen).min(self.block_tree.blocks.len().saturating_sub(1));
            }
        }
        Ok(())
    }

    pub fn toggle_focused_task(&mut self) -> Result<(), String> {
        if let Some(e) = toggle_task_with_workflow_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block_idx,
            self.preferred_workflow_later,
        ) {
            self.apply_outliner_edit(e)?;
        }
        Ok(())
    }

    pub fn cycle_focused_priority(&mut self) -> Result<(), String> {
        if let Some(e) =
            cycle_priority_edit(&self.source_text, &self.block_tree, self.focused_block_idx)
        {
            self.apply_outliner_edit(e)?;
        }
        Ok(())
    }

    /// Deletes the focused block and its descendant subtree cleanly.
    pub fn delete_focused_subtree(&mut self) -> Result<(), String> {
        if let Some(e) = delete_subtree_edit(&self.block_tree, self.focused_block_idx) {
            self.apply_outliner_edit(e)?;
        }
        Ok(())
    }

    /// Scans the active buffer and configured `pages_dir` (`<= 128` files) for `template:: <name>`
    /// and inserts the expanded blocks after the focused block.
    pub fn apply_template_from_vault(&mut self, template_name: &str) -> Result<usize, String> {
        let needle = template_name.trim();
        if needle.is_empty() {
            return Err("template name must not be empty".to_owned());
        }
        let mut found =
            srx_editor::outliner::extract_templates(&self.source_text, &self.block_tree)
                .into_iter()
                .find(|t| t.name.eq_ignore_ascii_case(needle));
        if found.is_none()
            && let Some(root) = self.vault_root.clone()
        {
            let settings = read_configured_vault_settings(Some(&root));
            let pages_dir = root.join(&settings.pages_dir);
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
                    if let Ok(Some(text)) = Self::safe_read_vault_file(&root, &rel) {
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
        let today = civil_ymd_from_unix_secs(secs);
        let line_count = tpl.lines.len();
        let edit = srx_editor::outliner::insert_template_after_block_edit(
            &self.source_text,
            &self.block_tree,
            self.focused_block_idx,
            &tpl,
            today,
        )
        .ok_or_else(|| "cannot insert template in current document grammar".to_owned())?;
        self.apply_outliner_edit(edit)?;
        Ok(line_count)
    }

    /// Snapshots the current document text with its fold and zoom view state.
    fn undo_entry(&self) -> DesktopOutlinerUndoEntry {
        DesktopOutlinerUndoEntry {
            text: self.source_text.clone(),
            collapsed: self.collapsed_blocks.clone(),
            zoomed_block: self.zoomed_block_idx,
        }
    }

    /// Reparses `entry` and restores its folds, zoom, visible focus, and heights.
    fn restore_undo_entry(&mut self, entry: DesktopOutlinerUndoEntry) {
        let rel = self.active_rel_path.clone();
        self.parse_into_state(rel, entry.text);
        self.collapsed_blocks = entry.collapsed;
        self.zoomed_block_idx = entry.zoomed_block;
        self.ensure_focus_visible();
        self.rebuild_heights();
        self.dirty = self.source_blake3 != self.persisted_blake3;
        self.last_edit_at = Some(Instant::now());
    }

    /// Reverts the last in-memory outliner edit without altering `persisted_blake3`.
    pub fn undo_outliner_edit(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        if self.redo_stack.len() >= MAX_OUTLINER_UNDO {
            self.redo_stack.remove(0);
        }
        self.redo_stack.push(self.undo_entry());
        self.restore_undo_entry(prev);
        true
    }

    /// Re-applies the last undone in-memory outliner edit without altering `persisted_blake3`.
    pub fn redo_outliner_edit(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        if self.undo_stack.len() >= MAX_OUTLINER_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(self.undo_entry());
        self.restore_undo_entry(next);
        true
    }

    /// Reveals or hides the active SRS card answer.
    pub fn toggle_srs_answer(&mut self) {
        self.srs_answer_revealed = !self.srs_answer_revealed;
    }

    /// Detects static click-to-focus embed cards (never spawns shells or PTYs directly).
    pub fn classify_static_embed(body: &str) -> Option<(&'static str, String)> {
        let trimmed = body.trim();
        for (prefix, label) in [
            ("{{embed-code ", "Code Embed"),
            ("{{embed-thread ", "Thread Embed"),
            ("{{embed-terminal ", "Terminal Embed"),
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix)
                && let Some(target) = rest.strip_suffix("}}")
            {
                return Some((label, target.trim().to_owned()));
            }
        }
        None
    }

    /// Inserts a flat query response into the bounded 64-entry cache keyed by `(graph_rev, expr)`.
    pub fn cache_query_result(&mut self, graph_rev: u64, expr: String, resp: GraphQueryResp) {
        if self.query_cache.len() >= MAX_OUTLINER_QUERY_CACHE
            && let Some(oldest) = self.query_cache.keys().next().cloned()
        {
            self.query_cache.remove(&oldest);
        }
        self.query_cache.insert((graph_rev, expr), resp);
    }

    /// Pins a page or block reference at the top of `ToolId::BlockStack`.
    pub fn push_block_stack(&mut self, item: BlockStackRef) {
        self.block_stack.push_dedup(item);
    }

    /// Updates cached due `#card` SRS review entries (`FF-238`).
    pub fn set_srs_due(&mut self, cards: Vec<srx_proto::SrsCardEntry>, due_total: u64) {
        self.srs_due_cards = cards;
        self.srs_due_total = due_total;
        self.selected_srs_idx = self
            .selected_srs_idx
            .min(self.srs_due_cards.len().saturating_sub(1));
    }

    /// Switches the active GPUI outliner tab (`Notes`, `SRS`, `Graph`, `Whiteboard`).
    pub fn select_tab(&mut self, tab: DesktopOutlinerTab) {
        self.active_tab = tab;
    }

    /// Records a local optimistic SRS review rating and advances the selected card cursor.
    pub fn record_local_srs_rating(&mut self, rating: srx_proto::SrsRating) {
        if let Some(card) = self.srs_due_cards.get_mut(self.selected_srs_idx) {
            card.last_rating = Some(rating);
            card.repetitions = match rating {
                srx_proto::SrsRating::Again => 0,
                _ => card.repetitions.saturating_add(1),
            };
            if rating == srx_proto::SrsRating::Again {
                card.lapses = card.lapses.saturating_add(1);
            }
            self.srs_last_rating_note = Some(format!(
                "Rated '{}' ({rating:?}); sync pending via CMD_SRS_RECORD_REVIEW",
                card.slug
            ));
            self.srs_answer_revealed = false;
            if self.selected_srs_idx + 1 < self.srs_due_cards.len() {
                self.selected_srs_idx += 1;
            }
        }
    }

    /// Loads a parsed YAML whiteboard document into the `Whiteboard` tab (`FF-239`).
    pub fn load_whiteboard(&mut self, slug: String, doc: srx_kit::WhiteboardDocument) {
        self.active_whiteboard_slug = Some(slug);
        self.active_whiteboard = Some(doc);
    }

    /// Loads a read-only PDF annotation sidecar into the `Whiteboard` tab (`FF-239`).
    pub fn load_pdf_annotations(&mut self, stem: String, sidecar: srx_kit::PdfAnnotationSidecar) {
        self.active_pdf_stem = Some(stem);
        self.active_pdf_annots = Some(sidecar);
    }

    /// Appends one secret-checked shape to the active whiteboard using integer basis points.
    pub fn add_whiteboard_shape(
        &mut self,
        kind: srx_kit::WhiteboardShapeKind,
        label: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<String, String> {
        let label = label.into();
        let target = target.into();
        let matcher = LinearSecretMatcher::default();
        if matches!(
            matcher.scan(label.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || matches!(
            matcher.scan(target.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.auto_save_paused_reason =
                Some("Secret detected in whiteboard shape; edit rejected.".to_owned());
            return Err("secret_detected".to_owned());
        }
        let slug = self
            .active_whiteboard_slug
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if self.active_whiteboard_slug.is_none() {
            self.active_whiteboard_slug = Some(slug.clone());
        }
        let doc = self
            .active_whiteboard
            .get_or_insert_with(|| srx_kit::WhiteboardDocument {
                version: 1,
                title: slug,
                shapes: Vec::new(),
            });
        if doc.shapes.len() >= srx_kit::MAX_WHITEBOARD_SHAPES {
            return Err(format!(
                "whiteboard shape limit {} reached",
                srx_kit::MAX_WHITEBOARD_SHAPES
            ));
        }
        let mut n = doc.shapes.len().saturating_add(1);
        let id = loop {
            let candidate = format!("s{n}");
            if !doc.shapes.iter().any(|s| s.id == candidate) {
                break candidate;
            }
            n = n.saturating_add(1);
        };
        let idx = doc.shapes.len();
        let x_bp = u16::try_from(500 + (idx % 5) * 1800)
            .unwrap_or(8_500)
            .min(8_500);
        let y_bp = u16::try_from(500 + (idx / 5) * 1400)
            .unwrap_or(8_500)
            .min(8_500);
        doc.shapes.push(srx_kit::WhiteboardShape {
            id: id.clone(),
            kind,
            x_bp,
            y_bp,
            w_bp: 1_600,
            h_bp: 900,
            label,
            target,
            from_id: None,
            to_id: None,
            color: None,
        });
        self.auto_save_paused_reason = None;
        Ok(id)
    }

    /// Nudges a whiteboard shape by `(dx_bp, dy_bp)`, clamped to `0..=10_000`.
    pub fn nudge_whiteboard_shape(&mut self, shape_id: &str, dx_bp: i32, dy_bp: i32) -> bool {
        let Some(doc) = self.active_whiteboard.as_mut() else {
            return false;
        };
        let Some(shape) = doc.shapes.iter_mut().find(|s| s.id == shape_id) else {
            return false;
        };
        let next_x = (i32::from(shape.x_bp).saturating_add(dx_bp)).clamp(0, 10_000);
        let next_y = (i32::from(shape.y_bp).saturating_add(dy_bp)).clamp(0, 10_000);
        shape.x_bp = u16::try_from(next_x).unwrap_or(0);
        shape.y_bp = u16::try_from(next_y).unwrap_or(0);
        true
    }

    /// Removes one shape by ID from the active whiteboard.
    pub fn remove_whiteboard_shape(&mut self, shape_id: &str) -> bool {
        let Some(doc) = self.active_whiteboard.as_mut() else {
            return false;
        };
        let before = doc.shapes.len();
        doc.shapes.retain(|s| s.id != shape_id);
        doc.shapes.len() < before
    }

    /// Appends one secret-checked annotation to the read-only PDF sidecar (`FF-239`).
    pub fn add_pdf_annotation(
        &mut self,
        page: u32,
        kind: srx_kit::PdfAnnotKind,
        note: impl Into<String>,
    ) -> Result<String, String> {
        let note = note.into();
        if matches!(
            LinearSecretMatcher::default().scan(note.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.auto_save_paused_reason =
                Some("Secret detected in PDF annotation; edit rejected.".to_owned());
            return Err("secret_detected".to_owned());
        }
        let stem = self
            .active_pdf_stem
            .clone()
            .unwrap_or_else(|| "notes".to_owned());
        if self.active_pdf_stem.is_none() {
            self.active_pdf_stem = Some(stem.clone());
        }
        let sidecar = self
            .active_pdf_annots
            .get_or_insert_with(|| srx_kit::PdfAnnotationSidecar {
                version: 1,
                pdf_stem: stem,
                annotations: Vec::new(),
            });
        if sidecar.annotations.len() >= srx_kit::MAX_PDF_ANNOTATIONS {
            return Err(format!(
                "pdf annotation limit {} reached",
                srx_kit::MAX_PDF_ANNOTATIONS
            ));
        }
        let mut n = sidecar.annotations.len().saturating_add(1);
        let id = loop {
            let candidate = format!("a{n}");
            if !sidecar.annotations.iter().any(|a| a.id == candidate) {
                break candidate;
            }
            n = n.saturating_add(1);
        };
        let color = match kind {
            srx_kit::PdfAnnotKind::Highlight => "#f5c542",
            srx_kit::PdfAnnotKind::StickyNote => "#4aa3ff",
            srx_kit::PdfAnnotKind::InkStroke => "#ff6b6b",
        };
        let idx = sidecar.annotations.len();
        let y_bp = u16::try_from(1_000 + (idx % 8) * 900)
            .unwrap_or(8_200)
            .min(9_000);
        sidecar.annotations.push(srx_kit::PdfAnnotation {
            id: id.clone(),
            page: page.max(1),
            kind,
            x_bp: 1_000,
            y_bp,
            w_bp: 3_000,
            h_bp: 500,
            color: color.to_owned(),
            note_redacted: note,
            quote_redacted: None,
            block_uuid: None,
        });
        self.auto_save_paused_reason = None;
        Ok(id)
    }

    /// Removes one annotation by ID from the active PDF sidecar.
    pub fn remove_pdf_annotation(&mut self, annot_id: &str) -> bool {
        let Some(sidecar) = self.active_pdf_annots.as_mut() else {
            return false;
        };
        let before = sidecar.annotations.len();
        sidecar.annotations.retain(|a| a.id != annot_id);
        sidecar.annotations.len() < before
    }

    /// Updates the deterministic Graph View force layout (`FF-235`).
    pub fn set_force_layout(&mut self, layout: srx_proto::GraphForceLayoutResp) {
        self.force_layout = Some(layout);
    }

    /// Evaluates opt-in live embed upgrade on `DesktopGui` (`FF-236`, cap `<= 2`).
    pub fn try_open_live_embed(
        &mut self,
        kind: srx_policy::LiveEmbedKind,
        cedar_verdict: srx_policy::PolicyVerdict,
    ) -> srx_policy::LiveEmbedVerdict {
        let verdict = srx_policy::evaluate_live_embed_policy(&srx_policy::LiveEmbedRequest {
            surface: srx_proto::SurfaceKind::DesktopGui,
            kind,
            user_global_opt_in: self.live_embed_opt_in,
            cedar_verdict,
            active_live_embeds: self.active_live_embeds,
        });
        if verdict == srx_policy::LiveEmbedVerdict::LivePermitted {
            self.active_live_embeds = self.active_live_embeds.saturating_add(1);
        }
        verdict
    }

    /// Resolves a note ref page: a path under a page or journal dir stays a path, else a slug.
    fn resolve_note_rel_path(&self, root: &Path, page: &str) -> String {
        let settings = read_configured_vault_settings(Some(root));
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
            return self.resolve_slug_rel_path(slug);
        }
        if page.ends_with(".md") || page.ends_with(".org") {
            return page.to_owned();
        }
        let exts = if settings.preferred_format == "org" {
            ["org", "md"]
        } else {
            ["md", "org"]
        };
        exts.iter()
            .map(|ext| format!("{page}.{ext}"))
            .find(|rel| {
                std::fs::symlink_metadata(root.join(rel)).is_ok_and(|m| m.file_type().is_file())
            })
            .unwrap_or_else(|| format!("{page}.{}", exts[0]))
    }

    /// Activates the outliner from a validated `SrxRefUri::Note` jump target.
    pub fn open_note_ref(&mut self, uri: &srx_kit::SrxRefUri) -> Result<String, String> {
        let srx_kit::SrxRefUri::Note { page, block_id } = uri else {
            return Err("outliner accepts only srx-ref://note/ targets".to_owned());
        };
        let rel_path = if let Some(root) = self.vault_root.as_deref() {
            self.resolve_note_rel_path(root, page)
        } else if page.starts_with("journals/") || page.starts_with("pages/") {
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
        // Load the target page so a later save never writes this buffer to another path.
        if self.active_rel_path != rel_path {
            let text = match self.vault_root.as_deref() {
                Some(root) => Self::safe_read_vault_file(root, &rel_path)?,
                None => None,
            };
            let exists_on_disk = text.is_some();
            self.load_document_from_disk(
                rel_path.clone(),
                text.unwrap_or_default(),
                exists_on_disk,
            );
        }
        self.active = true;
        self.embed_focus_target = block_id.clone();
        if let Some(target_id) = block_id.as_deref()
            && let Some(idx) = self
                .block_tree
                .blocks
                .iter()
                .position(|b| b.explicit_uuid.as_deref() == Some(target_id))
        {
            self.focused_block_idx = idx;
        }
        Ok(rel_path)
    }
}

/// Formats styled inline spans into compact plain text for Live-Preview display.
fn render_spans_plain(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for span in spans {
        match span {
            InlineSpan::Text(s)
            | InlineSpan::Bold(s)
            | InlineSpan::Italic(s)
            | InlineSpan::Code(s)
            | InlineSpan::Highlight(s)
            | InlineSpan::Strike(s)
            | InlineSpan::Cloze(s)
            | InlineSpan::Url(s) => out.push_str(s),
            InlineSpan::Query(s) => {
                out.push_str("{{query ");
                out.push_str(s);
                out.push_str("}}");
            }
            InlineSpan::EmbedPage(s) => {
                out.push_str("[page: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::EmbedBlock(s) => {
                out.push_str("[block: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::Math(s) => {
                out.push('$');
                out.push_str(s);
                out.push('$');
            }
            InlineSpan::DisplayMath(s) => {
                out.push_str("$$");
                out.push_str(s);
                out.push_str("$$");
            }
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
                out.push_str("((");
                out.push_str(s);
                out.push_str("))");
            }
            InlineSpan::EmbedCode(s) => {
                out.push_str("[code: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::EmbedThread(s) => {
                out.push_str("[thread: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::EmbedTerminal(s) => {
                out.push_str("[terminal: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::ExternalLink { label, .. } => out.push_str(label),
        }
    }
    out
}

/// Renders the peer `MainStage` Outliner view (`PaneKind::DocsOutline`).
pub fn render_outliner_stage(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = chrome_border_ref(theme_id, chrome);
    let state = &view.outliner;
    let grammar_label = match state.block_tree.grammar {
        DocumentGrammar::BulletOutliner => "BulletOutliner",
        DocumentGrammar::ProseSections => "ProseSections",
        DocumentGrammar::OrgOutliner => "OrgOutliner",
    };

    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(if state.active_rel_path.is_empty() {
                            "Daily Journal".to_owned()
                        } else {
                            state.active_rel_path.clone()
                        }),
                )
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(grammar_label),
                )
                .child(
                    div()
                        .id("outliner-journal-prev-btn")
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let target = this.outliner.journal_rel_path_shifted(-1);
                            this.open_outliner_page_by_rel_path(target, None);
                            cx.notify();
                        }))
                        .child("< Prev"),
                )
                .child(
                    div()
                        .id("outliner-journal-btn")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_journal_view();
                            cx.notify();
                        }))
                        .child("Today"),
                )
                .child(
                    div()
                        .id("outliner-journal-next-btn")
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let target = this.outliner.journal_rel_path_shifted(1);
                            this.open_outliner_page_by_rel_path(target, None);
                            cx.notify();
                        }))
                        .child("Next >"),
                )
                .when_some(state.default_home.clone(), |el, home| {
                    el.child(
                        div()
                            .id("outliner-home-btn")
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_outliner_slug(&home, None);
                                cx.notify();
                            }))
                            .child("Home"),
                    )
                })
                .child(
                    div()
                        .id("outliner-save-btn")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.dirty {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(if state.dirty {
                            chrome.accent_primary
                        } else {
                            border
                        }))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_save();
                            cx.notify();
                        }))
                        .child(if state.save_in_flight {
                            "Saving..."
                        } else if state.dirty {
                            "Save *"
                        } else {
                            "Saved"
                        }),
                )
                .child(
                    div()
                        .id("outliner-fav-toggle-btn")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(
                            if state
                                .favorites
                                .iter()
                                .any(|f| f.eq_ignore_ascii_case(&state.active_slug))
                            {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            },
                        ))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.toggle_favorite_active_page();
                            cx.notify();
                        }))
                        .child(
                            if state
                                .favorites
                                .iter()
                                .any(|f| f.eq_ignore_ascii_case(&state.active_slug))
                            {
                                "★"
                            } else {
                                "☆"
                            },
                        ),
                )
                .child(
                    div()
                        .id("outliner-pin-page-btn")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let title = if this.outliner.active_slug.is_empty() {
                                "page".to_owned()
                            } else {
                                this.outliner.active_slug.clone()
                            };
                            let preview = this
                                .outliner
                                .block_tree
                                .blocks
                                .first()
                                .map(|b| render_spans_plain(&b.spans))
                                .unwrap_or_default();
                            this.outliner.push_block_stack(BlockStackRef {
                                slug: title.clone(),
                                rel_path: this.outliner.active_rel_path.clone(),
                                ord: 0,
                                explicit_uuid: None,
                                title,
                                preview_redacted: preview,
                            });
                            this.inspector_open = true;
                            this.active_drawer_tool = srx_kit::ToolId::BlockStack;
                            cx.notify();
                        }))
                        .child("Pin Page"),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .id("outliner-tab-notes")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Notes {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Notes);
                            cx.notify();
                        }))
                        .child("Notes"),
                )
                .child(
                    div()
                        .id("outliner-tab-srs")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Srs {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Srs);
                            this.request_outliner_srs_due();
                            cx.notify();
                        }))
                        .child(format!("SRS ({})", state.srs_due_total)),
                )
                .child(
                    div()
                        .id("outliner-tab-graph")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Graph {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Graph);
                            this.request_outliner_graph_layout();
                            cx.notify();
                        }))
                        .child("Graph"),
                )
                .child(
                    div()
                        .id("outliner-tab-board")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(
                            if state.active_tab == DesktopOutlinerTab::Whiteboard {
                                chrome.bg_selection
                            } else {
                                chrome.bg_canvas
                            },
                        ))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Whiteboard);
                            cx.notify();
                        }))
                        .child("Board"),
                )
                .child(
                    div()
                        .id("outliner-raw-toggle")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.raw_source_mode = !this.outliner.raw_source_mode;
                            cx.notify();
                        }))
                        .child(if state.raw_source_mode { "Live" } else { "Raw" }),
                )
                .child(
                    div()
                        .id("outliner-blockstack-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.inspector_open = true;
                            this.active_drawer_tool = srx_kit::ToolId::BlockStack;
                            cx.notify();
                        }))
                        .child(format!("BlockStack ({})", state.block_stack.refs.len())),
                )
                .child(
                    div()
                        .id("outliner-back-thread")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.active = false;
                            cx.notify();
                        }))
                        .child("Thread"),
                ),
        );

    let mut body = div()
        .id("outliner-stage-scroll")
        .flex()
        .flex_col()
        .gap_2()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .p_3();
    body = body.child(header);

    if state.active_tab == DesktopOutlinerTab::Srs {
        return body.child(crate::gpui::canvas::render_srs_panel(view, cx));
    }

    if state.active_tab == DesktopOutlinerTab::Graph {
        return body.child(crate::gpui::canvas::render_graph_panel(view, cx));
    }

    if state.active_tab == DesktopOutlinerTab::Whiteboard {
        return body.child(crate::gpui::canvas::render_whiteboard_panel(view, cx));
    }

    if !state.available_templates.is_empty() && !view.shell.is_kiosk_tv() {
        let mut tpl_bar = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Templates:"),
            );
        for (idx, tpl_name) in state.available_templates.iter().take(12).enumerate() {
            let name_clone = tpl_name.clone();
            tpl_bar = tpl_bar.child(
                div()
                    .id(SharedString::from(format!("outliner-tpl-chip-{idx}")))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(err) = this.outliner.apply_template_from_vault(&name_clone) {
                            this.outliner.last_error = Some(err);
                        }
                        cx.notify();
                    }))
                    .child(format!("+ {tpl_name}")),
            );
        }
        body = body.child(tpl_bar);
    }

    if !state.favorites.is_empty() {
        let mut fav_bar = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Favorites:"),
            );
        for (idx, fav) in state.favorites.iter().take(12).enumerate() {
            let fav_slug = fav.clone();
            let active_fav = fav.eq_ignore_ascii_case(&state.active_slug);
            fav_bar = fav_bar.child(
                div()
                    .id(SharedString::from(format!("outliner-fav-chip-{idx}")))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(if active_fav {
                        chrome.bg_selection
                    } else {
                        chrome.bg_recessed
                    }))
                    .border_1()
                    .border_color(rgba8(if active_fav {
                        chrome.accent_primary
                    } else {
                        border
                    }))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_slug(&fav_slug, None);
                        cx.notify();
                    }))
                    .child(format!("★ {fav}")),
            );
        }
        body = body.child(fav_bar);
    }

    if !state.page_list.is_empty() {
        let mut switcher = div().flex().flex_row().flex_wrap().items_center().gap_1();
        for (idx, p) in state.page_list.iter().take(12).enumerate() {
            let rel = p.rel_path.clone();
            let active_page = p.rel_path == state.active_rel_path;
            switcher = switcher.child(
                div()
                    .id(SharedString::from(format!("outliner-page-chip-{idx}")))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(if active_page {
                        chrome.bg_selection
                    } else {
                        chrome.bg_recessed
                    }))
                    .border_1()
                    .border_color(rgba8(if active_page {
                        chrome.accent_primary
                    } else {
                        border
                    }))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_page_by_rel_path(rel.clone(), None);
                        cx.notify();
                    }))
                    .child(p.title.clone()),
            );
        }
        body = body.child(switcher);
    }

    if let Some(zoom_idx) = state.zoomed_block_idx {
        let mut crumbs = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border))
            .child(
                div()
                    .id("outliner-zoom-root")
                    .px_1p5()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.outliner.unzoom();
                        cx.notify();
                    }))
                    .child(if state.active_slug.is_empty() {
                        "Page".to_owned()
                    } else {
                        state.active_slug.clone()
                    }),
            );
        let mut chain = Vec::new();
        let mut cur = Some(zoom_idx);
        let mut guard = 0usize;
        while let Some(ci) = cur
            && guard < 16
        {
            guard += 1;
            chain.push(ci);
            cur = state.block_tree.blocks.get(ci).and_then(|b| b.parent);
        }
        chain.reverse();
        for (k, ci) in chain.into_iter().enumerate() {
            let label = state
                .block_tree
                .blocks
                .get(ci)
                .map(|b| {
                    let t = render_spans_plain(&b.spans);
                    let short: String = t.chars().take(28).collect();
                    if short.is_empty() {
                        format!("Block {ci}")
                    } else {
                        short
                    }
                })
                .unwrap_or_else(|| format!("Block {ci}"));
            crumbs = crumbs
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(">"),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("outliner-zoom-crumb-{k}")))
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.outliner.zoom_to_block(ci);
                            cx.notify();
                        }))
                        .child(label),
                );
        }
        body = body.child(crumbs);
    }

    if let Some(err) = &state.last_error {
        body = body.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.accent_primary))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("ERROR: {err}")),
                )
                .child(
                    div()
                        .id("outliner-dismiss-err")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.last_error = None;
                            cx.notify();
                        }))
                        .child("Dismiss"),
                ),
        );
    }

    if let Some(reason) = &state.auto_save_paused_reason {
        body = body.child(
            div()
                .px_3()
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.accent_primary))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(format!("AUTO-SAVE PAUSED: {reason}")),
        );
    }
    if let Some(conflict) = &state.conflict_banner {
        body = body.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.accent_primary))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("CONFLICT: {conflict}")),
                )
                .child(
                    div()
                        .id("outliner-reload-conflict")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.reload_active_outliner_document();
                            cx.notify();
                        }))
                        .child("Reload from Disk"),
                ),
        );
    }

    let mut blocks_col = div().flex().flex_col().gap_1().flex_1().min_h_0();
    if !state.block_tree.page_properties.is_empty() {
        let mut props_bar = div().flex().flex_row().flex_wrap().items_center().gap_1();
        for prop in state.block_tree.page_properties.iter().take(12) {
            props_bar = props_bar.child(
                div()
                    .px_1p5()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("{}:: {}", prop.key, prop.value)),
            );
        }
        body = body.child(props_bar);
    }
    if state.raw_source_mode {
        blocks_col = blocks_col.child(
            div()
                .p_3()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(state.source_text.clone()),
        );
    } else if state.block_tree.blocks.is_empty() {
        blocks_col = blocks_col.child(
            div()
                .id("outliner-empty-create")
                .p_3()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    if !this.shell.is_kiosk_tv() {
                        let _ = this.outliner.insert_text_in_focused_block("");
                        this.active_input = crate::gpui::state::InputTarget::OutlinerBlock;
                        cx.notify();
                    }
                }))
                .child("Empty page. Click to start typing or press Cmd+Shift+J to return."),
        );
    } else {
        let visible = state.visible_block_indices();
        let editing_block = view.active_input == crate::gpui::state::InputTarget::OutlinerBlock;
        let kiosk = view.shell.is_kiosk_tv();
        for idx in visible {
            let block = &state.block_tree.blocks[idx];
            let collapsed = state.collapsed_blocks.contains(&idx);
            let focused = idx == state.focused_block_idx;
            let raw_start = block.content_range.start.0 as usize;
            let raw_end = (block.content_range.end.0 as usize).min(state.source_text.len());
            let raw_body = state
                .source_text
                .get(raw_start..raw_end)
                .unwrap_or("")
                .to_owned();
            let base_depth = state
                .zoomed_block_idx
                .and_then(|z| state.block_tree.blocks.get(z))
                .map_or(0, |b| b.depth);
            let indent_px = f32::from(block.depth.saturating_sub(base_depth).min(8)) * 16.0;
            let embed = DesktopOutlinerState::classify_static_embed(&raw_body);

            let mut row = div()
                .id(SharedString::from(format!("outliner-block-{idx}")))
                .flex()
                .flex_col()
                .gap_1()
                .pl(px(8.0 + indent_px))
                .pr_2()
                .py_1()
                .rounded(px(chip_r))
                .when(focused, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.outliner.focus_block(idx);
                    if !this.shell.is_kiosk_tv() {
                        this.active_input = crate::gpui::state::InputTarget::OutlinerBlock;
                    }
                    cx.notify();
                }));

            let mut line = div().flex().flex_row().items_center().gap_2();
            line = line.child(
                div()
                    .id(SharedString::from(format!("outliner-fold-{idx}")))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.shell.is_kiosk_tv() {
                            this.outliner.toggle_collapse(idx);
                        } else {
                            let _ = this.outliner.toggle_collapse_persisted(idx);
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }))
                    .child(if collapsed { "▸" } else { "▾" }),
            );

            if let Some(marker) = block.task_state {
                let badge = match marker {
                    srx_editor::outliner::TaskMarker::Todo
                    | srx_editor::outliner::TaskMarker::Later => "[ ]",
                    srx_editor::outliner::TaskMarker::Doing
                    | srx_editor::outliner::TaskMarker::Now => "[~]",
                    srx_editor::outliner::TaskMarker::Done => "[x]",
                    srx_editor::outliner::TaskMarker::Waiting => "[!]",
                    srx_editor::outliner::TaskMarker::Cancelled => "[-]",
                };
                line = line.child(
                    div()
                        .id(SharedString::from(format!("outliner-chk-{idx}")))
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !this.shell.is_kiosk_tv() {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.toggle_focused_task();
                                cx.stop_propagation();
                                cx.notify();
                            }
                        }))
                        .child(badge),
                );
            }

            if focused && editing_block {
                let mut cur = state.cursor_byte_in_block.min(raw_body.len());
                while cur > 0 && !raw_body.is_char_boundary(cur) {
                    cur -= 1;
                }
                let with_caret = format!("{}|{}", &raw_body[..cur], &raw_body[cur..]);
                line = line.child(
                    div()
                        .flex_1()
                        .text_sm()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(with_caret),
                );
            } else {
                match live_preview_for_block(&state.source_text, block, focused, false) {
                    BlockPreview::Raw(s) => {
                        line = line.child(
                            div()
                                .flex_1()
                                .text_sm()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(s.to_owned()),
                        );
                    }
                    BlockPreview::Rendered(spans) => {
                        line = line.child(render_inline_spans(
                            view, idx, spans, chrome, border, chip_r, cx,
                        ));
                    }
                }
            }

            if let Some(due_ns) = block.due_ns() {
                let (y, m, d) = civil_ymd_from_unix_secs(due_ns / 1_000_000_000);
                line = line.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("due {y:04}-{m:02}-{d:02}")),
                );
            }

            let lb = srx_editor::outliner::parse_block_logbook(&state.source_text, block);
            if lb.active_clock_start.is_some() || lb.total_seconds > 0 {
                let clock_label = if lb.active_clock_start.is_some() {
                    "⏱ running".to_owned()
                } else {
                    format!(
                        "⏱ {}",
                        srx_editor::outliner::format_logbook_duration(lb.total_seconds)
                    )
                };
                line = line.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(clock_label),
                );
            }

            if let Some(callout) =
                srx_editor::outliner::parse_block_callout(&state.source_text, block)
            {
                line = line.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("[{}] {}", callout.kind.label(), callout.body)),
                );
            }

            if focused && !kiosk {
                let pin_uuid = block.explicit_uuid.clone();
                let pin_ord = u32::try_from(idx).unwrap_or(0);
                let pin_preview = render_spans_plain(&block.spans);
                line = line.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-task-{idx}")),
                            "✓",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.toggle_focused_task();
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-prio-{idx}")),
                            "#",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.cycle_focused_priority();
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-out-{idx}")),
                            "←",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.outdent_focused_subtree();
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-in-{idx}")),
                            "→",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.indent_focused_subtree();
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-zoom-{idx}")),
                            "Zoom",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.zoom_to_block(idx);
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-del-{idx}")),
                            "Del",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let _ = this.outliner.delete_focused_subtree();
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-clock-{idx}")),
                            "⏱",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                let now_secs = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                                    .unwrap_or(0);
                                if let Ok(running) =
                                    this.outliner.toggle_focused_block_clock(now_secs)
                                {
                                    this.status_message = if running {
                                        "Started clock.".to_owned()
                                    } else {
                                        "Stopped clock.".to_owned()
                                    };
                                }
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-uuid-{idx}")),
                            "((id))",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                this.outliner.focus_block(idx);
                                if let Ok(ref_str) = this.outliner.ensure_focused_block_uuid() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        ref_str.clone(),
                                    ));
                                    this.status_message = format!("Copied block ref {ref_str}");
                                }
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        ))
                        .child(block_action_btn(
                            SharedString::from(format!("outliner-act-pin-{idx}")),
                            "Pin",
                            chip_r,
                            chrome,
                            border,
                            cx.listener(move |this, _, _, cx| {
                                let slug = this.outliner.active_slug.clone();
                                this.outliner.push_block_stack(BlockStackRef {
                                    slug: slug.clone(),
                                    rel_path: this.outliner.active_rel_path.clone(),
                                    ord: pin_ord,
                                    explicit_uuid: pin_uuid.clone(),
                                    title: format!("{slug}#{pin_ord}"),
                                    preview_redacted: pin_preview.clone(),
                                });
                                this.inspector_open = true;
                                this.active_drawer_tool = srx_kit::ToolId::BlockStack;
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        )),
                );
            }
            row = row.child(line);

            if !block.properties.is_empty() {
                let mut prop_bar = div().flex().flex_row().flex_wrap().gap_1().pl_4();
                for prop in &block.properties {
                    prop_bar = prop_bar.child(
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("{}: {}", prop.key, prop.value)),
                    );
                }
                row = row.child(prop_bar);
            }

            if let Some((label, target)) = embed {
                let target_clone = target.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("outliner-embed-{idx}")))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.outliner.embed_focus_target = Some(target_clone.clone());
                            match label {
                                "Code Embed" => {
                                    this.outliner.active = false;
                                    let _ = this.open_workspace_file(&target_clone);
                                }
                                "Thread Embed" => {
                                    this.outliner.active = false;
                                    this.set_workspace_mode(srx_kit::WorkspaceMode::ThreadFirst);
                                }
                                "Terminal Embed" => {
                                    let _ = this.open_tool(srx_kit::ToolId::Terminal);
                                }
                                _ => {}
                            }
                            this.status_message = format!("Focused {label}: {target_clone}");
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(format!("[{label}] {target} (click to focus)")),
                );
            }

            blocks_col = blocks_col.child(row);
        }
    }

    body = body.child(blocks_col);

    let linked_count = state.backlinks.iter().filter(|h| h.linked).count();
    let unlinked_count = state.backlinks.iter().filter(|h| !h.linked).count();
    let mut bl = div()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!(
                            "Backlinks — Linked ({linked_count}) / Unlinked ({unlinked_count})"
                        )),
                )
                .child(
                    div()
                        .id("outliner-toggle-unlinked")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.include_unlinked_backlinks =
                                !this.outliner.include_unlinked_backlinks;
                            this.request_outliner_backlinks();
                            cx.notify();
                        }))
                        .child(if state.include_unlinked_backlinks {
                            "Hide Unlinked"
                        } else {
                            "Show Unlinked"
                        }),
                ),
        );
    for (idx, hit) in state.backlinks.iter().take(16).enumerate() {
        let slug = hit.src_slug.clone();
        let kind = if hit.linked { "linked" } else { "unlinked" };
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .id(SharedString::from(format!("outliner-backlink-{idx}")))
                    .flex_1()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_slug(&slug, None);
                        cx.notify();
                    }))
                    .child(format!(
                        "[{kind}] {} — {}",
                        hit.src_slug, hit.snippet_redacted
                    )),
            );
        if !hit.linked && !view.shell.is_kiosk_tv() {
            let src_rel = hit.src_rel_path.clone();
            let ord = hit.ord as usize;
            let target = if state.active_slug.is_empty() {
                state
                    .active_rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&state.active_rel_path)
                    .trim_end_matches(".md")
                    .trim_end_matches(".org")
                    .to_owned()
            } else {
                state.active_slug.clone()
            };
            row = row.child(
                div()
                    .id(SharedString::from(format!("outliner-link-mention-{idx}")))
                    .px_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.link_unlinked_outliner_mention(&src_rel, ord, &target);
                        cx.stop_propagation();
                        cx.notify();
                    }))
                    .child("Link"),
            );
        }
        bl = bl.child(row);
    }
    body = body.child(bl);

    body.child(crate::gpui::neighbors::render_neighbors_strip(view, cx))
}

fn block_action_btn(
    id: SharedString,
    label: &'static str,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_1p5()
        .py_0p5()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(border))
        .text_xs()
        .text_color(rgba8(chrome.fg_primary))
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
}

fn render_inline_spans(
    view: &SharbhDesktopView,
    block_idx: usize,
    spans: &[InlineSpan],
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let mut row = div()
        .flex()
        .flex_1()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1()
        .text_sm();
    for (sidx, span) in spans.iter().enumerate() {
        match span {
            InlineSpan::Text(s) => {
                row = row.child(div().text_color(rgba8(chrome.fg_primary)).child(s.clone()));
            }
            InlineSpan::Bold(s) => {
                row = row.child(
                    div()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(s.clone()),
                );
            }
            InlineSpan::Italic(s) => {
                row = row.child(
                    div()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(s.clone()),
                );
            }
            InlineSpan::Code(s) => {
                row = row.child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(s.clone()),
                );
            }
            InlineSpan::Highlight(s) => {
                row = row.child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .text_color(rgba8(chrome.fg_primary))
                        .child(s.clone()),
                );
            }
            InlineSpan::Strike(s) => {
                row = row.child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("~~{s}~~")),
                );
            }
            InlineSpan::Cloze(_) => {
                row = row.child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child("[...]"),
                );
            }
            InlineSpan::Url(u) => {
                row = row.child(
                    div()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(u.clone()),
                );
            }
            InlineSpan::ExternalLink { label, .. } => {
                row = row.child(
                    div()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(label.clone()),
                );
            }
            InlineSpan::WikiLink(target) => {
                let t = target.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("il-link-{block_idx}-{sidx}")))
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_outliner_slug(&t, None);
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(format!("[[{target}]]")),
                );
            }
            InlineSpan::Tag(tag) => {
                let t = tag.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("il-tag-{block_idx}-{sidx}")))
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.run_outliner_tag_query(&t);
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(format!("#{tag}")),
                );
            }
            InlineSpan::BlockRef(uuid) => {
                let expr = format!("(({uuid}))");
                let resolved = view.outliner.resolved_embeds.get(&expr);
                let label = resolved
                    .map(|r| r.body_redacted.clone())
                    .unwrap_or_else(|| expr.clone());
                let jump_slug = resolved.map(|r| r.slug.clone());
                let jump_uuid = uuid.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("il-bref-{block_idx}-{sidx}")))
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(slug) = &jump_slug {
                                this.open_outliner_slug(slug, Some(jump_uuid.clone()));
                            }
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            InlineSpan::EmbedPage(slug) => {
                let expr = format!("[[{slug}]]");
                let preview = view
                    .outliner
                    .resolved_embeds
                    .get(&expr)
                    .map(|r| r.body_redacted.clone())
                    .unwrap_or_else(|| format!("Embed page: {slug}"));
                let target_slug = slug.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("il-ep-{block_idx}-{sidx}")))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_outliner_slug(&target_slug, None);
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(preview),
                );
            }
            InlineSpan::EmbedBlock(uuid) => {
                let expr = format!("(({uuid}))");
                let resolved = view.outliner.resolved_embeds.get(&expr);
                let preview = resolved
                    .map(|r| r.body_redacted.clone())
                    .unwrap_or_else(|| format!("Embed block: {uuid}"));
                let jump_slug = resolved.map(|r| r.slug.clone());
                let jump_uuid = uuid.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("il-eb-{block_idx}-{sidx}")))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(slug) = &jump_slug {
                                this.open_outliner_slug(slug, Some(jump_uuid.clone()));
                            }
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(preview),
                );
            }
            InlineSpan::Query(expr) => {
                let cached = view
                    .outliner
                    .query_cache
                    .iter()
                    .rev()
                    .find(|((_, k), _)| k == expr)
                    .map(|(_, v)| v);
                let mut qbox = div()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .child(format!("Query: {expr}")),
                    );
                if let Some(resp) = cached {
                    for (ri, r) in resp.rows.iter().take(6).enumerate() {
                        let rs = r.slug.clone();
                        qbox = qbox.child(
                            div()
                                .id(SharedString::from(format!("il-qr-{block_idx}-{sidx}-{ri}")))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.open_outliner_slug(&rs, None);
                                    cx.stop_propagation();
                                    cx.notify();
                                }))
                                .child(format!("• {} — {}", r.slug, r.body_redacted)),
                        );
                    }
                }
                row = row.child(qbox);
            }
            InlineSpan::EmbedCode(s) => {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("[code: {s}]")),
                );
            }
            InlineSpan::EmbedThread(s) => {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("[thread: {s}]")),
                );
            }
            InlineSpan::EmbedTerminal(s) => {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("[terminal: {s}]")),
                );
            }
            InlineSpan::Math(s) => {
                row = row.child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("${s}$")),
                );
            }
            InlineSpan::DisplayMath(s) => {
                row = row.child(
                    div()
                        .px_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(format!("$${s}$$")),
                );
            }
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_editor::{ByteOffset, HeightIndex};
    use srx_proto::TrustRank;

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
            let mut st = DesktopOutlinerState {
                vault_root: Some(PathBuf::from("/tmp/gpui-rename-utf8")),
                ..Default::default()
            };
            st.load_document_from_disk(*rel, *body, true);
            let req = st
                .build_rename_page_req("Renamed")
                .unwrap_or_else(|e| panic!("rename req for {body:?}: {e}"));
            assert_eq!(req.old_title, *want, "old_title for {body:?}");
        }
    }

    #[test]
    fn loads_dual_grammar_folds_heights_pauses_secrets_and_caps_query_cache() {
        let mut st = DesktopOutlinerState::default();
        st.load_document(
            "journals/2026_12_26.md",
            "- TODO Ship outliner #core\n  - Child note\n    owner:: sarvex\n- DONE Old item\n",
        );
        assert_eq!(st.block_tree.grammar, DocumentGrammar::BulletOutliner);
        assert_eq!(st.open_task_count, 1);
        assert_eq!(
            st.heights.total_height_px(),
            st.block_tree.blocks.len() as u64
        );

        st.toggle_collapse(0);
        assert!(st.heights.total_height_px() < st.block_tree.blocks.len() as u64);

        // Secret pauses auto-save and leaves source unchanged.
        let before = st.source_text.clone();
        let res = st.apply_outliner_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "ghp_1234567890abcdef1234567890abcdef1234\n".to_owned(),
        });
        assert!(res.is_err());
        assert!(st.auto_save_paused_reason.is_some());
        assert_eq!(st.source_text, before);

        // Static embeds classify without execution.
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-code src/lib.rs}}"),
            Some(("Code Embed", "src/lib.rs".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-thread t-42}}"),
            Some(("Thread Embed", "t-42".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-terminal pty-1}}"),
            Some(("Terminal Embed", "pty-1".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("plain bullet"),
            None
        );

        // Query cache stays bounded at 64 entries.
        for i in 0..(MAX_OUTLINER_QUERY_CACHE + 10) {
            st.cache_query_result(
                1,
                format!("{{{{query (tag t{i})}}}}"),
                GraphQueryResp {
                    graph_rev: 1,
                    rows: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                    cas_overflow_digest: None,
                    diagnostic: None,
                },
            );
        }
        assert_eq!(st.query_cache.len(), MAX_OUTLINER_QUERY_CACHE);

        let _ = TrustRank::OperatorSigned;
    }

    #[test]
    fn open_note_ref_activates_outliner_and_rejects_other_variants() {
        let mut st = DesktopOutlinerState::default();
        assert!(!st.active);
        let note = srx_kit::SrxRefUri::Note {
            page: "Architecture".to_owned(),
            block_id: Some("blk-1".to_owned()),
        };
        let rel = st
            .open_note_ref(&note)
            .unwrap_or_else(|e| panic!("note ref failed: {e}"));
        assert_eq!(rel, "pages/Architecture.md");
        assert!(st.active);
        assert_eq!(st.active_slug, "architecture");
        assert_eq!(st.embed_focus_target.as_deref(), Some("blk-1"));

        let tool_ref = srx_kit::SrxRefUri::Tool {
            tool: srx_kit::ToolId::Review,
        };
        assert!(st.open_note_ref(&tool_ref).is_err());
    }

    #[test]
    fn open_note_ref_never_keeps_previous_buffer_under_target_path() {
        let dir = std::env::temp_dir().join(format!("srx-ui-note-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // `pages/c.md` is a directory, so `safe_read_vault_file` rejects it.
        std::fs::create_dir_all(dir.join("pages/c.md")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(dir.join("pages/d.md"), "- D\n").unwrap_or_else(|e| panic!("write: {e}"));
        std::fs::write(dir.join("pages/a___b.md"), "- AB\n")
            .unwrap_or_else(|e| panic!("write: {e}"));
        let note = |page: &str| srx_kit::SrxRefUri::Note {
            page: page.to_owned(),
            block_id: None,
        };
        let page_a = |vault_root: Option<PathBuf>| {
            let mut st = DesktopOutlinerState {
                vault_root,
                ..Default::default()
            };
            st.load_document_from_disk("pages/a.md", "- A\n", true);
            st.insert_text_in_focused_block("x")
                .unwrap_or_else(|e| panic!("edit page a: {e}"));
            assert!(st.dirty);
            st
        };

        // A missing page (with or without a vault) opens as an empty page with an empty baseline.
        for vault_root in [Some(dir.clone()), None] {
            let mut st = page_a(vault_root);
            let rel = st
                .open_note_ref(&note("b"))
                .unwrap_or_else(|e| panic!("open missing page b: {e}"));
            assert_eq!(rel, "pages/b.md");
            assert_eq!(st.active_rel_path, "pages/b.md");
            assert_eq!(st.source_text, "", "page a text must not move to page b");
            assert!(!st.dirty);
            assert_eq!(st.persisted_text_len, 0);
            assert_eq!(st.persisted_blake3, *blake3::hash(b"").as_bytes());
            assert!(st.undo_stack.is_empty());
        }

        // A read failure keeps page a and its path, and returns the error.
        let mut st = page_a(Some(dir.clone()));
        assert!(st.open_note_ref(&note("c")).is_err());
        assert_eq!(st.active_rel_path, "pages/a.md");
        assert_eq!(st.source_text, "- Ax\n");
        assert!(st.dirty);

        // A jump inside the active page keeps its unsaved edits.
        let mut st = DesktopOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        st.load_document_from_disk("pages/d.md", "- D\n", true);
        st.insert_text_in_focused_block("x")
            .unwrap_or_else(|e| panic!("edit page d: {e}"));
        st.open_note_ref(&note("d"))
            .unwrap_or_else(|e| panic!("open active page d: {e}"));
        assert_eq!(st.source_text, "- Dx\n");
        assert!(st.dirty);

        // A namespace page resolves to its `___` file, as the normal slug open path does.
        let mut st = page_a(Some(dir.clone()));
        let rel = st
            .open_note_ref(&note("a/b"))
            .unwrap_or_else(|e| panic!("open namespace page a/b: {e}"));
        assert_eq!(rel, "pages/a___b.md");
        assert_eq!(st.active_rel_path, "pages/a___b.md");
        assert_eq!(st.source_text, "- AB\n");
        assert!(!st.dirty);
        st.insert_text_in_focused_block("x")
            .unwrap_or_else(|e| panic!("edit page a/b: {e}"));
        st.open_note_ref(&note("a/b"))
            .unwrap_or_else(|e| panic!("open active namespace page a/b: {e}"));
        assert_eq!(st.source_text, "- ABx\n");
        assert!(st.dirty);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v040_live_embed_defaults_static_and_enforces_cap_two() {
        let mut st = DesktopOutlinerState::default();
        assert!(!st.live_embed_opt_in);
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::StaticDefault
        );
        st.live_embed_opt_in = true;
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::LivePermitted
        );
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::AgentThread,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::LivePermitted
        );
        assert!(matches!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::Denied(_)
        ));
    }

    #[test]
    fn v040_tabs_srs_rating_whiteboard_and_pdf_state_work() {
        let mut st = DesktopOutlinerState::default();
        assert_eq!(st.active_tab, DesktopOutlinerTab::Notes);
        st.select_tab(DesktopOutlinerTab::Srs);
        assert_eq!(st.active_tab, DesktopOutlinerTab::Srs);

        st.set_srs_due(
            vec![
                srx_proto::SrsCardEntry {
                    block_id: 1,
                    slug: "a".to_owned(),
                    rel_path: "pages/a.md".to_owned(),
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
                    slug: "b".to_owned(),
                    rel_path: "pages/b.md".to_owned(),
                    ord: 0,
                    prompt_redacted: "Q2".to_owned(),
                    answer_redacted: String::new(),
                    ease_bp: 2500,
                    interval_days: 1,
                    repetitions: 1,
                    lapses: 0,
                    due_epoch_s: 1_700_000_000,
                    last_rating: None,
                },
            ],
            2,
        );
        st.record_local_srs_rating(srx_proto::SrsRating::Good);
        assert_eq!(st.srs_due_cards[0].repetitions, 1);
        assert_eq!(st.selected_srs_idx, 1);
        assert!(st.srs_last_rating_note.is_some());

        st.select_tab(DesktopOutlinerTab::Whiteboard);
        st.load_whiteboard(
            "arch".to_owned(),
            srx_kit::WhiteboardDocument {
                version: 1,
                title: "Arch".to_owned(),
                shapes: Vec::new(),
            },
        );
        st.load_pdf_annotations(
            "paper".to_owned(),
            srx_kit::PdfAnnotationSidecar {
                version: 1,
                pdf_stem: "paper".to_owned(),
                annotations: Vec::new(),
            },
        );
        assert_eq!(st.active_whiteboard_slug.as_deref(), Some("arch"));
        assert!(st.active_whiteboard.is_some());
        assert_eq!(st.active_pdf_stem.as_deref(), Some("paper"));
        assert!(st.active_pdf_annots.is_some());
    }

    #[test]
    fn v040_whiteboard_and_pdf_editing_enforces_bounds_and_secret_guard() {
        let mut st = DesktopOutlinerState::default();

        // Rejects secret tokens before mutating state.
        let secret_wb = st.add_whiteboard_shape(
            srx_kit::WhiteboardShapeKind::Text,
            "ghp_1234567890abcdef1234567890abcdef1234",
            "",
        );
        assert!(secret_wb.is_err());
        assert!(st.auto_save_paused_reason.is_some());
        assert!(st.active_whiteboard.is_none());

        let id1 = st
            .add_whiteboard_shape(srx_kit::WhiteboardShapeKind::Rect, "API", "")
            .unwrap_or_else(|e| panic!("add shape failed: {e}"));
        assert!(st.auto_save_paused_reason.is_none());
        assert!(st.nudge_whiteboard_shape(&id1, 20_000, -20_000));
        let shape = &st
            .active_whiteboard
            .as_ref()
            .unwrap_or_else(|| panic!("missing board"))
            .shapes[0];
        assert_eq!(shape.x_bp, 10_000);
        assert_eq!(shape.y_bp, 0);
        assert!(st.remove_whiteboard_shape(&id1));
        assert!(!st.remove_whiteboard_shape(&id1));

        let secret_pdf = st.add_pdf_annotation(
            1,
            srx_kit::PdfAnnotKind::StickyNote,
            "ghp_1234567890abcdef1234567890abcdef1234",
        );
        assert!(secret_pdf.is_err());
        assert!(st.auto_save_paused_reason.is_some());
        assert!(st.active_pdf_annots.is_none());

        let aid = st
            .add_pdf_annotation(2, srx_kit::PdfAnnotKind::Highlight, "Key lemma")
            .unwrap_or_else(|e| panic!("add pdf annot failed: {e}"));
        assert_eq!(
            st.active_pdf_annots
                .as_ref()
                .unwrap_or_else(|| panic!("missing sidecar"))
                .annotations
                .len(),
            1
        );
        assert!(st.remove_pdf_annotation(&aid));
        assert!(!st.remove_pdf_annotation(&aid));
    }

    #[test]
    fn wysiwyg_block_editing_split_merge_indent_move_task_undo_and_persisted_blake3_preserved() {
        let mut st = DesktopOutlinerState::default();
        let initial = "- Alpha\n- Beta\n";
        st.load_document_from_disk("pages/notes.md", initial, true);
        let disk_hash = st.persisted_blake3;
        let disk_len = st.persisted_text_len;
        assert!(!st.dirty);

        st.focus_block(0);
        st.move_cursor_end();
        st.insert_text_in_focused_block(" Gamma")
            .unwrap_or_else(|e| panic!("insert: {e}"));
        assert!(st.dirty);
        assert_eq!(st.persisted_blake3, disk_hash);
        assert_eq!(st.persisted_text_len, disk_len);
        assert_ne!(st.source_blake3, disk_hash);
        assert_eq!(st.focused_block_content(), Some("Alpha Gamma"));

        st.cursor_byte_in_block = 5;
        st.split_or_insert_block()
            .unwrap_or_else(|e| panic!("split: {e}"));
        assert_eq!(st.block_tree.blocks.len(), 3);
        assert_eq!(st.focused_block_idx, 1);

        st.cursor_byte_in_block = 0;
        st.backspace_in_focused_block()
            .unwrap_or_else(|e| panic!("merge: {e}"));
        assert_eq!(st.block_tree.blocks.len(), 2);
        assert_eq!(st.focused_block_content(), Some("Alpha Gamma"));

        st.focus_block(1);
        st.indent_focused_subtree()
            .unwrap_or_else(|e| panic!("indent: {e}"));
        assert_eq!(st.block_tree.blocks[1].depth, 1);
        st.outdent_focused_subtree()
            .unwrap_or_else(|e| panic!("outdent: {e}"));
        assert_eq!(st.block_tree.blocks[1].depth, 0);

        st.move_focused_subtree_up()
            .unwrap_or_else(|e| panic!("move up: {e}"));
        assert_eq!(st.focused_block_idx, 0);
        assert_eq!(st.focused_block_content(), Some("Beta"));
        st.move_focused_subtree_down()
            .unwrap_or_else(|e| panic!("move down: {e}"));
        assert_eq!(st.focused_block_idx, 1);

        st.toggle_focused_task()
            .unwrap_or_else(|e| panic!("task: {e}"));
        assert!(st.source_text.contains("TODO Beta"));
        st.cycle_focused_priority()
            .unwrap_or_else(|e| panic!("prio: {e}"));
        assert!(st.source_text.contains("[#A] Beta"));

        while st.undo_outliner_edit() {}
        assert_eq!(st.source_text, initial);
        assert!(!st.dirty);
        assert!(st.redo_outliner_edit());
        assert!(st.dirty);
        assert_eq!(st.persisted_blake3, disk_hash);
    }

    #[test]
    fn zoom_and_srs_flip_and_today_journal_and_namespace_slug() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk(
            "pages/Project___Design.md",
            "- Root\n  - Child A\n  - Child B\n- Other\n",
            true,
        );
        assert_eq!(st.active_slug, "project/design");
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 3]);

        st.zoom_to_block(0);
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2]);
        st.unzoom();
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 3]);

        let today = DesktopOutlinerState::today_journal_rel_path(None);
        assert!(today.starts_with("journals/") && today.ends_with(".md"));
        assert_eq!(today.len(), "journals/2026_12_27.md".len());

        st.set_srs_due(
            vec![srx_proto::SrsCardEntry {
                block_id: 7,
                slug: "project/design".to_owned(),
                rel_path: "pages/Project___Design.md".to_owned(),
                ord: 0,
                prompt_redacted: "Q?".to_owned(),
                answer_redacted: "A!".to_owned(),
                ease_bp: 2500,
                interval_days: 1,
                repetitions: 0,
                lapses: 0,
                due_epoch_s: 1_700_000_000,
                last_rating: None,
            }],
            1,
        );
        assert!(!st.srs_answer_revealed);
        st.toggle_srs_answer();
        assert!(st.srs_answer_revealed);
        st.record_local_srs_rating(srx_proto::SrsRating::Good);
        assert!(!st.srs_answer_revealed);
    }

    #[test]
    fn journal_date_shift_handles_month_leap_and_year_boundaries() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk("journals/2026_12_31.md", "- NYE\n", true);
        assert_eq!(st.journal_rel_path_shifted(1), "journals/2027_01_01.md");
        assert_eq!(st.journal_rel_path_shifted(-1), "journals/2026_12_30.md");

        st.load_document_from_disk("journals/2024_02_28.md", "- Pre-leap\n", true);
        assert_eq!(st.journal_rel_path_shifted(1), "journals/2024_02_29.md");

        st.load_document_from_disk("journals/2024_03_01.md", "- Post-leap\n", true);
        assert_eq!(st.journal_rel_path_shifted(-1), "journals/2024_02_29.md");
    }

    #[test]
    fn sync_vault_settings_loads_workflow_org_format_favorites_and_home() {
        let dir = std::env::temp_dir().join(format!("srx-ui-logseq-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            r#"
[outliner]
pages_directory = "notes"
journals_directory = "daily"
preferred_format = "org"
preferred_workflow = "now"
default_home = "Contents"
favorites = ["Architecture", "../escape", "Roadmap"]
"#,
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let mut st = DesktopOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        st.sync_vault_settings();
        assert!(st.preferred_workflow_later);
        assert_eq!(st.default_home.as_deref(), Some("Contents"));
        assert_eq!(
            st.favorites,
            vec!["Architecture".to_owned(), "Roadmap".to_owned()]
        );
        let today = DesktopOutlinerState::today_journal_rel_path(Some(&dir));
        assert!(today.starts_with("daily/") && today.ends_with(".org"));
        let cands = DesktopOutlinerState::slug_to_candidate_rel_paths("arch", Some(&dir));
        assert_eq!(cands[0], "notes/arch.org");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toggle_favorite_and_delete_focused_subtree_update_state_and_undo() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk("pages/alpha.md", "- Parent\n  - Child\n- Sibling\n", true);
        assert!(st.toggle_favorite_active_page());
        assert_eq!(st.favorites, vec!["alpha".to_owned()]);
        assert!(!st.toggle_favorite_active_page());
        assert!(st.favorites.is_empty());

        st.focus_block(0);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete subtree: {e}"));
        assert!(!st.source_text.contains("Parent"));
        assert!(!st.source_text.contains("Child"));
        assert!(st.source_text.contains("Sibling"));
        assert!(st.dirty);
        assert!(st.undo_outliner_edit());
        assert!(st.source_text.contains("Parent"));
    }

    #[test]
    fn toggle_favorite_persists_to_logseq_toml_and_survives_resync() {
        let dir = std::env::temp_dir().join(format!("srx-ui-fav-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"Home\"\npreferred_workflow = \"now\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let mut st = DesktopOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        st.sync_vault_settings();
        assert_eq!(st.default_home.as_deref(), Some("Home"));
        st.load_document_from_disk("pages/arch.md", "- Arch\n", true);

        assert!(st.toggle_favorite_active_page());
        assert_eq!(st.favorites, vec!["arch".to_owned()]);
        let raw = std::fs::read_to_string(dir.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("read logseq.toml: {e}"));
        assert!(raw.contains("default_home = \"Home\""), "{raw}");
        assert!(raw.contains("preferred_workflow = \"now\""), "{raw}");
        assert!(raw.contains("favorites = [\"arch\"]"), "{raw}");

        st.sync_vault_settings();
        assert_eq!(st.favorites, vec!["arch".to_owned()]);

        assert!(!st.toggle_favorite_active_page());
        assert!(st.favorites.is_empty());
        st.sync_vault_settings();
        assert!(
            st.favorites.is_empty(),
            "unstarred favorite must not resurrect"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_template_from_vault_inserts_children_and_marks_dirty() {
        let dir = std::env::temp_dir().join(format!("srx-ui-tpl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            dir.join("pages/templates.md"),
            "- Standup\n  template:: standup\n  template-including-parent:: false\n  - Plan <% today %>\n  - Blockers\n",
        )
        .unwrap_or_else(|e| panic!("write tpl: {e}"));

        let mut st = DesktopOutlinerState {
            vault_root: Some(dir.clone()),
            ..Default::default()
        };
        st.sync_vault_settings();
        assert_eq!(st.available_templates, vec!["standup".to_owned()]);
        st.load_document_from_disk("journals/2026_12_28.md", "- Log\n", true);
        let count = st
            .apply_template_from_vault("standup")
            .unwrap_or_else(|e| panic!("apply template: {e}"));
        assert_eq!(count, 2);
        assert!(st.dirty);
        assert!(st.source_text.contains("Plan [["));
        assert!(st.source_text.contains("Blockers"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn page_properties_and_due_date_badge_data_populate_on_load() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk(
            "pages/plan.md",
            "alias:: roadmap\n- TODO Ship release SCHEDULED: <2026-12-28 Mon>\n",
            true,
        );
        assert!(
            st.block_tree
                .page_properties
                .iter()
                .any(|p| p.key == "alias" && p.value == "roadmap")
        );
        let due_ns = st.block_tree.blocks[0]
            .due_ns()
            .unwrap_or_else(|| panic!("expected due_ns"));
        assert_eq!(
            civil_ymd_from_unix_secs(due_ns / 1_000_000_000),
            (2026, 12, 28)
        );

        st.load_document_from_disk(
            "pages/fold.md",
            "- Parent\n  collapsed:: true\n  - Hidden child\n- Visible sibling\n",
            true,
        );
        assert!(st.collapsed_blocks.contains(&0));
        let vis = st.visible_block_indices();
        assert!(!vis.contains(&1), "hidden child must be collapsed: {vis:?}");
        assert!(vis.contains(&2));
    }

    #[test]
    fn toggle_collapse_persisted_updates_markdown_heights_and_undo() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk("pages/fold.md", "- Parent\n  - Hidden child\n", true);
        let full_h = st.heights.total_height_px();
        assert_eq!(st.toggle_collapse_persisted(0), Ok(true));
        assert!(st.dirty);
        assert!(st.source_text.contains("collapsed:: true"));
        assert!(st.heights.total_height_px() < full_h);

        assert_eq!(st.toggle_collapse_persisted(0), Ok(false));
        assert!(!st.source_text.contains("collapsed:: true"));
        assert_eq!(st.heights.total_height_px(), full_h);

        assert!(st.undo_outliner_edit());
        assert!(st.source_text.contains("collapsed:: true"));
    }

    #[test]
    fn build_link_mention_patch_creates_safe_cas_edit_and_blocks_secrets() {
        let dir = std::env::temp_dir().join(format!("srx-ui-link-mention-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(dir.join(".srx"));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::write(dir.join(".srx/vault.toml"), "version = 1\n");
        let _ = std::fs::write(dir.join("pages/src.md"), "- Discuss arch roadmap\n");

        let mut st = DesktopOutlinerState::default();
        st.vault_root = Some(dir.clone());
        let req = st
            .build_link_mention_patch("pages/src.md", 0, "arch")
            .unwrap_or_else(|e| panic!("expected patch req: {e}"));
        assert_eq!(req.rel_path, "pages/src.md");
        assert_eq!(req.edits.len(), 1);
        assert_eq!(req.edits[0].replacement, "[[arch]]");

        let _ = std::fs::write(
            dir.join("pages/secret.md"),
            "- arch sk-ant-api03-1234567890abcdef1234567890abcdef\n",
        );
        assert!(
            st.build_link_mention_patch("pages/secret.md", 0, "arch")
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fold_repro() -> DesktopOutlinerState {
        let mut st = DesktopOutlinerState::default();
        st.load_document(
            "pages/fold.md",
            "- Parent\n  - PChild\n- Target\n  - TChild\n- Last\n",
        );
        st
    }

    fn collapse(st: &mut DesktopOutlinerState, idx: usize) {
        st.toggle_collapse(idx);
        assert!(st.collapsed_blocks.contains(&idx));
    }

    #[test]
    fn fold_stays_on_target_after_delete_before() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(0);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2]);
    }

    #[test]
    fn fold_drops_when_collapsed_block_deleted() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(2);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert!(st.collapsed_blocks.is_empty());
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2]);
    }

    #[test]
    fn fold_follows_collapsed_block_moved_up() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(2);
        st.move_focused_subtree_up()
            .unwrap_or_else(|e| panic!("move up: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2, 3, 4]);
    }

    #[test]
    fn fold_follows_collapsed_block_passed_by_move_down() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(0);
        st.move_focused_subtree_down()
            .unwrap_or_else(|e| panic!("move down: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2, 3, 4]);
    }

    #[test]
    fn fold_follows_collapsed_block_moved_down() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(2);
        st.move_focused_subtree_down()
            .unwrap_or_else(|e| panic!("move down: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([3]));
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn fold_shifts_after_insert_before() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.apply_outliner_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "- New\n".to_owned(),
        })
        .unwrap_or_else(|e| panic!("insert: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([3]));
    }

    #[test]
    fn nested_parent_and_child_folds_remap_after_insert_before() {
        let mut st = DesktopOutlinerState::default();
        st.load_document("pages/nest.md", "- Root\n  - Mid\n    - Leaf\n- Tail\n");
        collapse(&mut st, 0); // Root
        collapse(&mut st, 1); // Mid, a descendant of Root
        st.apply_outliner_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "- New\n".to_owned(),
        })
        .unwrap_or_else(|e| panic!("insert: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([1, 2]));
        assert_eq!(st.visible_block_indices(), vec![0, 1, 4]);
    }
    #[test]
    fn undo_and_redo_restore_fold_exactly() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        st.focus_block(0);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert!(st.undo_outliner_edit());
        assert_eq!(st.collapsed_blocks, BTreeSet::from([2]));
        assert_eq!(st.visible_block_indices(), vec![0, 1, 2, 4]);
        assert!(st.redo_outliner_edit());
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert_eq!(st.visible_block_indices(), vec![0, 2]);
    }

    #[test]
    fn fold_unchanged_for_edit_after_block() {
        let mut st = fold_repro();
        collapse(&mut st, 2);
        let end = st.source_text.len() as u64;
        st.apply_outliner_edit(TextEdit {
            range: ByteOffset(end)..ByteOffset(end),
            replacement: "- Appended\n".to_owned(),
        })
        .unwrap_or_else(|e| panic!("append: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([2]));
    }

    #[test]
    fn fold_follows_moved_duplicate_block() {
        // The folded block is itself moved, and a later block shares its text.
        let mut st = DesktopOutlinerState::default();
        st.load_document("pages/same.md", "- Todo\n  - a\n- Todo\n  - b\n");
        st.collapsed_blocks = BTreeSet::from([0]);
        st.rebuild_heights();
        st.focus_block(0);
        st.move_focused_subtree_down()
            .unwrap_or_else(|e| panic!("move down: {e}"));
        assert_eq!(
            st.collapsed_blocks,
            BTreeSet::from([2]),
            "{}",
            st.source_text
        );
        assert!(st.undo_outliner_edit());
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
    }

    #[test]
    fn zoom_follows_block_after_delete_before() {
        let mut st = fold_repro();
        st.zoom_to_block(2);
        assert_eq!(st.zoomed_block_idx, Some(2));
        st.focus_block(0);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(st.zoomed_block_idx, Some(0));
        assert!(st.undo_outliner_edit());
        assert_eq!(st.zoomed_block_idx, Some(2));
        assert!(st.redo_outliner_edit());
        assert_eq!(st.zoomed_block_idx, Some(0));
    }

    #[test]
    fn undo_moves_focus_to_visible_ancestor_or_first() {
        // Nearest visible ancestor is a non-zero block.
        let mut st = DesktopOutlinerState::default();
        st.load_document("pages/f.md", "- A\n  - B\n    - C\n- D\n");
        st.toggle_collapse(1); // fold B
        st.focus_block(3);
        st.toggle_focused_task()
            .unwrap_or_else(|e| panic!("task: {e}")); // undo entry saves fold {1}
        st.toggle_collapse(1); // unfold B, no undo entry
        assert!(st.collapsed_blocks.is_empty());
        st.focus_block(2); // C, now visible
        assert!(st.undo_outliner_edit()); // restores fold {1}; C is hidden again
        assert_eq!(st.collapsed_blocks, BTreeSet::from([1]));
        assert_eq!(st.focused_block_idx, 1); // ancestor B, not block 0
        assert!(st.visible_block_indices().contains(&st.focused_block_idx));

        // No visible ancestor under a zoom: focus falls to the first visible block.
        let mut sz = DesktopOutlinerState::default();
        sz.load_document("pages/f.md", "- A\n- B\n  - B1\n- C\n");
        sz.zoom_to_block(1); // visible = [1, 2]
        sz.focus_block(3);
        sz.toggle_focused_task()
            .unwrap_or_else(|e| panic!("task: {e}")); // undo entry saves zoom Some(1)
        sz.unzoom();
        sz.focus_block(0); // A, outside the restored zoom subtree
        assert!(sz.undo_outliner_edit());
        assert_eq!(sz.zoomed_block_idx, Some(1));
        let vis = sz.visible_block_indices();
        assert_eq!(sz.focused_block_idx, vis[0]); // first visible block
        assert_eq!(sz.focused_block_idx, 1);
    }

    #[test]
    fn fold_and_zoom_survive_index_preserving_edits() {
        type Edit = fn(&mut DesktopOutlinerState);
        // Fold and zoom on bullet block 1 (which owns child block 2); both stay on 1.
        let bullet: [(&str, &str, Edit); 4] = [
            ("indent", "- A\n- B\n  - B1\n- C\n", |st| {
                st.focus_block(1);
                st.indent_focused_subtree()
                    .unwrap_or_else(|e| panic!("indent: {e}"));
            }),
            ("outdent", "- A\n  - B\n    - B1\n- C\n", |st| {
                st.focus_block(1);
                st.outdent_focused_subtree()
                    .unwrap_or_else(|e| panic!("outdent: {e}"));
            }),
            ("task", "- A\n- B\n  - B1\n- C\n", |st| {
                st.focus_block(1);
                st.toggle_focused_task()
                    .unwrap_or_else(|e| panic!("task: {e}"));
            }),
            ("mention", "- A\n- B\n  - B1\n- C\n", |st| {
                st.focus_block(1);
                st.cursor_byte_in_block = 0;
                st.insert_text_in_focused_block("[[arch]] ")
                    .unwrap_or_else(|e| panic!("mention: {e}"));
            }),
        ];
        for (name, src, edit) in bullet {
            let mut st = DesktopOutlinerState::default();
            st.load_document("pages/b.md", src);
            st.collapsed_blocks = BTreeSet::from([1]);
            st.zoom_to_block(1);
            st.rebuild_heights();
            edit(&mut st);
            assert_ne!(st.source_text, src, "{name}: edit changed nothing");
            assert_eq!(
                st.collapsed_blocks,
                BTreeSet::from([1]),
                "{name}: {}",
                st.source_text
            );
            assert_eq!(st.zoomed_block_idx, Some(1), "{name}: {}", st.source_text);
        }
        // A character typed at byte 0 of a folded prose block keeps the fold.
        let mut st = DesktopOutlinerState::default();
        st.load_document("pages/p.md", "Hello world\n\nSecond para\n");
        assert_eq!(st.block_tree.grammar, DocumentGrammar::ProseSections);
        st.collapsed_blocks = BTreeSet::from([1]);
        st.rebuild_heights();
        st.focus_block(1);
        st.cursor_byte_in_block = 0;
        st.insert_text_in_focused_block("x")
            .unwrap_or_else(|e| panic!("type: {e}"));
        assert_eq!(st.source_text, "Hello world\n\nxSecond para\n");
        assert_eq!(
            st.collapsed_blocks,
            BTreeSet::from([1]),
            "{}",
            st.source_text
        );
        // A character typed at byte 0 of a zoomed prose block keeps the zoom.
        let mut sz = DesktopOutlinerState::default();
        sz.load_document("pages/p.md", "Hello world\n\nSecond para\n");
        sz.zoom_to_block(1);
        sz.focus_block(1);
        sz.cursor_byte_in_block = 0;
        sz.insert_text_in_focused_block("x")
            .unwrap_or_else(|e| panic!("type: {e}"));
        assert_eq!(sz.source_text, "Hello world\n\nxSecond para\n");
        assert_eq!(sz.zoomed_block_idx, Some(1), "{}", sz.source_text);
    }

    #[test]
    fn rebuild_heights_tracks_folds_after_edit_and_undo() {
        // Stale folds give a different visible height than the remapped folds, so a
        // missing rebuild in restore_undo_entry would leave the undo total wrong.
        let mut st = DesktopOutlinerState::default();
        st.load_document(
            "pages/h.md",
            "- Parent\n  - PChild\n- Target\n  - T1\n  - T2\n- Last\n",
        );
        collapse(&mut st, 2); // Target hides T1 and T2
        assert_eq!(st.heights.total_height_px(), 4);
        assert_eq!(
            st.heights.total_height_px(),
            st.visible_block_indices().len() as u64
        );
        st.focus_block(0);
        st.delete_focused_subtree()
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(st.collapsed_blocks, BTreeSet::from([0]));
        assert_eq!(st.heights.total_height_px(), 2);
        assert_eq!(
            st.heights.total_height_px(),
            st.visible_block_indices().len() as u64
        );
        assert!(st.undo_outliner_edit());
        assert_eq!(st.collapsed_blocks, BTreeSet::from([2]));
        assert_eq!(st.heights.total_height_px(), 4);
        assert_eq!(
            st.heights.total_height_px(),
            st.visible_block_indices().len() as u64
        );
    }

    #[test]
    fn gpui_ensure_uuid_and_logbook_clock_work_with_undo() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk("pages/work.md", "- TODO Profile parser\n", true);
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
        assert!(st.undo_outliner_edit());
    }

    #[test]
    fn build_rename_page_req_validates_title_secrets_and_preserves_extension() {
        let mut st = DesktopOutlinerState::default();
        st.vault_root = Some(PathBuf::from("/tmp/gpui-rename-vault"));
        st.load_document_from_disk("pages/old.org", "#+TITLE: Old Org\n* Item\n", true);
        let req = st
            .build_rename_page_req("Project/New Org")
            .unwrap_or_else(|e| panic!("rename req: {e}"));
        assert_eq!(req.old_title, "Old Org");
        assert_eq!(req.new_rel_path, "pages/project___new org.org");
        assert!(
            st.build_rename_page_req("ghp_123456789012345678901234567890123456")
                .is_err()
        );
        st.load_document_from_disk("journals/2026_12_29.md", "- Today\n", true);
        assert!(st.build_rename_page_req("Renamed").is_err());
    }

    #[test]
    fn gpui_planning_dates_properties_and_callouts_work_with_undo() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk(
            "pages/plan.md",
            "- TODO Ship Wave 31\n- #+BEGIN_TIP\n  Pure Rust\n  #+END_TIP\n",
            true,
        );
        st.focused_block_idx = 0;
        assert!(
            st.set_focused_block_planning(
                srx_editor::outliner::PlanningKind::Scheduled,
                Some("2026-12-30"),
                Some("+1w"),
            )
            .is_ok()
        );
        assert!(st.source_text.contains("SCHEDULED: <2026-12-30 Wed +1w>"));
        assert!(
            st.set_focused_block_property("owner", Some("sarvex"))
                .is_ok()
        );
        assert!(st.source_text.contains("owner:: sarvex"));
        assert!(st.undo_outliner_edit());
        assert!(!st.source_text.contains("owner:: sarvex"));
        let callout = st
            .block_tree
            .blocks
            .get(1)
            .and_then(|b| srx_editor::outliner::parse_block_callout(&st.source_text, b));
        assert_eq!(callout.map(|c| c.body), Some("Pure Rust".to_owned()));
    }

    #[test]
    fn gpui_update_vault_settings_persists_and_preserves_favorites_and_blocks_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "srx-gpui-settings-test-{}-{}",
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
        let mut st = DesktopOutlinerState::default();
        st.vault_root = Some(dir.clone());
        assert!(
            st.update_vault_settings(&VaultSettingsPatch {
                default_home: Some(Some("ghp_123456789012345678901234567890123456".to_owned())),
                ..Default::default()
            })
            .is_err()
        );
        let updated = st
            .update_vault_settings(&VaultSettingsPatch {
                preferred_format: Some("org".to_owned()),
                preferred_workflow: Some("now".to_owned()),
                default_home: Some(Some("Home".to_owned())),
                pages_dir: Some("notes".to_owned()),
                journals_dir: Some("daily".to_owned()),
            })
            .unwrap_or_else(|e| panic!("gpui update settings: {e}"));
        assert_eq!(updated.preferred_format, "org");
        assert!(updated.preferred_workflow_later);
        assert_eq!(updated.default_home.as_deref(), Some("Home"));
        assert_eq!(updated.favorites, vec!["arch".to_owned()]);
        assert_eq!(st.default_home.as_deref(), Some("Home"));
        assert!(st.preferred_workflow_later);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gpui_page_properties_and_math_spans_work_with_undo() {
        let mut st = DesktopOutlinerState::default();
        st.load_document_from_disk("pages/math.md", "- Formula $x^2$ and $$E=mc^2$$\n", true);
        let spans = &st.block_tree.blocks[0].spans;
        assert!(spans.contains(&InlineSpan::Math("x^2".to_owned())));
        assert!(spans.contains(&InlineSpan::DisplayMath("E=mc^2".to_owned())));
        assert!(render_spans_plain(spans).contains("$x^2$"));
        assert!(render_spans_plain(spans).contains("$$E=mc^2$$"));
        assert!(
            st.set_page_property("tok", Some("ghp_123456789012345678901234567890123456"))
                .is_err()
        );
        assert!(st.set_page_property("alias", Some("mvp")).is_ok());
        assert!(st.source_text.starts_with("alias:: mvp\n"));
        assert!(
            st.block_tree
                .page_properties
                .iter()
                .any(|p| p.key == "alias" && p.value == "mvp")
        );
        assert!(st.undo_outliner_edit());
        assert!(!st.source_text.contains("alias::"));
    }

    #[test]
    fn hardening_outliner_settings_ignores_symlink_and_oversized_logseq_toml() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-ui-outliner-hardening-{}-{nanos}",
            std::process::id()
        ));
        let srx_dir = base.join(".srx");
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&srx_dir).is_ok());

        let overlay = srx_dir.join("logseq.toml");
        let big = format!(
            "[outliner]\nfavorites = [\"arch\"]\n# {}\n",
            "x".repeat(64 * 1024)
        );
        assert!(std::fs::write(&overlay, big).is_ok());
        assert!(
            read_configured_vault_settings(Some(&base))
                .favorites
                .is_empty()
        );

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&overlay);
            let outside = base.join("outside.toml");
            assert!(std::fs::write(&outside, "[outliner]\nfavorites = [\"evil\"]\n").is_ok());
            assert!(std::os::unix::fs::symlink(&outside, &overlay).is_ok());
            assert!(
                read_configured_vault_settings(Some(&base))
                    .favorites
                    .is_empty()
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_delete_page_req_validates_non_journal_and_confirm() {
        let mut st = DesktopOutlinerState::default();
        st.vault_root = Some(PathBuf::from("/tmp/gpui-delete-vault"));
        st.load_document_from_disk("journals/2026_12_29.md", "- Today\n", true);
        assert!(st.build_delete_page_req("2026_12_29").is_err());

        st.load_document_from_disk("pages/temp.md", "title:: Temp\n- Bye\n", true);
        assert!(st.build_delete_page_req("").is_err());
        assert!(st.build_delete_page_req("Temp\u{202e}").is_err());
        let req = st
            .build_delete_page_req("Temp")
            .unwrap_or_else(|e| panic!("delete req: {e}"));
        assert_eq!(req.rel_path, "pages/temp.md");
        assert_eq!(req.confirm_title, "Temp");
        assert_eq!(req.expected_blake3, st.persisted_blake3);
    }
}
