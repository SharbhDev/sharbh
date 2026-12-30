//! Rebuildable `vault_id`-partitioned File Graph indexer (`design/outliner.md` §3).
//!
//! Uses `srx_editor::outliner::parse_outliner` as the single canonical parser and
//! scrubs all stored text with `LinearSecretMatcher` (`K-INV-12`).

use crate::store::SqliteSearchIndex;
use crate::types::IndexError;
use rusqlite::{OptionalExtension, params};
use srx_editor::outliner::{
    DocumentGrammar, MAX_OUTLINER_BYTES, MAX_TRANSCLUSION_DEPTH, OutlinerLinkKind, PropertyType,
    is_safe_property_url, normalize_page_slug, parse_outliner,
};
use srx_proto::{
    GraphBacklinkHit, GraphBacklinksResp, GraphNeighborEdge, GraphNeighborNode, GraphNeighborsResp,
    GraphPageListResp, GraphPageSummary, GraphRefTarget, GraphReindexPathResp, GraphResolveRefResp,
    GraphStatusResp, MAX_CLIENT_INLINE_PAGE_BYTES, TrustRank,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

/// Maximum lazy unlinked mention hits returned per `graph_backlinks` call.
pub const DEFAULT_MAX_UNLINKED_HITS: u32 = 100;
/// Maximum items returned per paginated graph catalog response.
pub const GRAPH_PAGE_MAX_ITEMS: u32 = 200;
/// Default safety cap on files processed during one full vault scan.
pub const DEFAULT_MAX_VAULT_FILES: usize = 10_000;

/// Summary emitted by [`scan_vault`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultScanSummary {
    pub vault_id: [u8; 32],
    pub files_indexed: usize,
    pub files_skipped: usize,
    pub duplicate_uuids: Vec<String>,
}

/// Returns `true` only when `root` contains an explicit File Graph marker.
///
/// Bare `pages/` directories (Next.js, Nuxt, Astro) return `false`.
pub fn is_marked_vault(root: &Path) -> bool {
    let srx_marker = root.join(".srx").join("vault.toml");
    let logseq_marker = root.join("logseq").join("config.edn");
    is_regular_non_symlink(&srx_marker) || is_regular_non_symlink(&logseq_marker)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

/// Computes the canonical 32-byte BLAKE3 vault partition ID from a vault root path.
pub fn compute_vault_id(root: &Path) -> [u8; 32] {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    *blake3::hash(canonical.to_string_lossy().as_bytes()).as_bytes()
}

fn scrub_text(input: &str) -> String {
    crate::vault::scrub_vault_text(input).0
}

pub(crate) fn trust_rank_val(val: i64) -> TrustRank {
    match val {
        0 => TrustRank::UntrustedExternal,
        1 => TrustRank::RepoUnverified,
        2 => TrustRank::ToolOutput,
        3 => TrustRank::VerifiedArtifact,
        _ => TrustRank::OperatorSigned,
    }
}

fn vault_doc_prefix(vault_id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("vault:");
    for b in vault_id {
        out.push_str(&format!("{b:02x}"));
    }
    out.push(':');
    out
}

/// Default vault page directory when `.srx/logseq.toml` sets no `pages_directory`.
const DEFAULT_PAGES_DIR: &str = "pages";
/// Default vault journal directory when `.srx/logseq.toml` sets no `journals_directory`.
const DEFAULT_JOURNALS_DIR: &str = "journals";

fn read_configured_vault_dirs(vault_root: &Path) -> (String, String) {
    let mut pages_dir = String::from(DEFAULT_PAGES_DIR);
    let mut journals_dir = String::from(DEFAULT_JOURNALS_DIR);
    let overlay_path = vault_root.join(".srx").join("logseq.toml");
    if let Ok(bytes) =
        srx_sys::read_regular_file_capped(&overlay_path, 64 * 1024, "outliner config")
        && let Ok(text) = String::from_utf8(bytes)
    {
        let mut in_outliner = false;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.starts_with('[') {
                in_outliner = line == "[outliner]";
                continue;
            }
            if !in_outliner {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() && srx_policy::is_safe_vault_rel_path(val) {
                    if key == "pages_directory" {
                        pages_dir = val.to_owned();
                    } else if key == "journals_directory" {
                        journals_dir = val.to_owned();
                    }
                }
            }
        }
    }
    (pages_dir, journals_dir)
}

/// Derives `(slug, title, namespace)` for a vault file from its vault-relative path.
///
/// Strips the configured `pages_dir` or `journals_dir` prefix before slug normalization, so a
/// vault with custom directories in `.srx/logseq.toml` gets the same bare slugs as a default
/// vault (`design/outliner.md` §3, `UNIQUE (vault_id, slug)`).
fn page_slug_from_rel_path(
    rel_path: &str,
    pages_dir: &str,
    journals_dir: &str,
) -> Result<(String, String, Option<String>), IndexError> {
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
    let slug = normalize_page_slug(no_ext)
        .or_else(|_| normalize_page_slug(base))
        .map_err(|e| IndexError::InvalidInput(format!("invalid page slug for {rel_path}: {e}")))?;
    let namespace = slug.rsplit_once('/').map(|(ns, _)| ns.to_owned());
    let title = base.replace("___", "/");
    Ok((slug, title, namespace))
}

fn safe_read_vault_file(root: &Path, rel_path: &str) -> Result<Option<(String, i64)>, IndexError> {
    if !srx_policy::is_safe_vault_rel_path(rel_path) {
        return Err(IndexError::InvalidInput(format!(
            "unsafe vault relative path: {rel_path}"
        )));
    }
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| IndexError::InvalidInput(format!("vault root unavailable: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(IndexError::InvalidInput(
            "vault root must be a regular non-symlink directory".to_owned(),
        ));
    }
    let segments: Vec<&str> = rel_path.split('/').collect();
    let mut cur = root.to_path_buf();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(IndexError::InvalidInput(format!(
                    "vault parent directory is a symlink or non-directory: {rel_path}"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(IndexError::Storage {
                    detail: format!("stat vault parent for {rel_path}: {e}"),
                });
            }
        }
    }
    let full = root.join(rel_path);
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(IndexError::Storage {
                detail: format!("stat vault file {rel_path}: {e}"),
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(IndexError::InvalidInput(format!(
            "vault entry is not a regular file (symlink refused): {rel_path}"
        )));
    }
    if meta.len() > MAX_OUTLINER_BYTES as u64 {
        return Err(IndexError::InvalidInput(format!(
            "vault entry exceeds {} bytes: {rel_path}",
            MAX_OUTLINER_BYTES
        )));
    }
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
                .open(&full)
                .map_err(|e| IndexError::InvalidInput(format!("open vault file {rel_path}: {e}")))?
        }
        #[cfg(not(unix))]
        {
            std::fs::File::open(&full).map_err(|e| IndexError::Storage {
                detail: format!("open vault file {rel_path}: {e}"),
            })?
        }
    };
    let open_meta = file.metadata().map_err(|e| IndexError::Storage {
        detail: format!("fstat vault file {rel_path}: {e}"),
    })?;
    if !open_meta.file_type().is_file() || open_meta.len() > MAX_OUTLINER_BYTES as u64 {
        return Err(IndexError::InvalidInput(format!(
            "vault entry failed post-open regular/size check: {rel_path}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return Err(IndexError::InvalidInput(format!(
                "vault entry changed during open: {rel_path}"
            )));
        }
    }
    let mut bytes = Vec::new();
    file.take((MAX_OUTLINER_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| IndexError::Storage {
            detail: format!("read vault file {rel_path}: {e}"),
        })?;
    if bytes.len() > MAX_OUTLINER_BYTES {
        return Err(IndexError::InvalidInput(format!(
            "vault entry exceeds {} bytes: {rel_path}",
            MAX_OUTLINER_BYTES
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| IndexError::InvalidInput(format!("vault file is not UTF-8: {rel_path}")))?;
    let mtime_ns = open_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    Ok(Some((text, mtime_ns)))
}

/// Removes one vault file and cascades its blocks, links, properties, and `doc_fts` entries.
pub fn remove_vault_file(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    rel_path: &str,
) -> Result<bool, IndexError> {
    let conn = idx.lock_conn()?;
    let file_id = format!("{}{rel_path}", vault_doc_prefix(vault_id));
    let removed_pages = conn
        .execute(
            "DELETE FROM graph_pages WHERE vault_id = ?1 AND rel_path = ?2",
            params![&vault_id[..], rel_path],
        )
        .map_err(storage_err)?;
    let _ = conn.execute("DELETE FROM doc_fts WHERE file_id = ?1", params![&file_id]);
    let _ = conn.execute(
        "DELETE FROM doc_chunks WHERE file_id = ?1",
        params![&file_id],
    );
    Ok(removed_pages > 0)
}

/// Indexes one vault Markdown file using `srx_editor::outliner::parse_outliner`.
///
/// Reads the page and journal directories from `.srx/logseq.toml` to derive the page slug.
pub fn index_vault_file(
    idx: &SqliteSearchIndex,
    vault_root: &Path,
    vault_id: &[u8; 32],
    rel_path: &str,
    trust_rank: TrustRank,
) -> Result<GraphReindexPathResp, IndexError> {
    let (pages_dir, journals_dir) = read_configured_vault_dirs(vault_root);
    index_vault_file_in_dirs(
        idx,
        vault_root,
        vault_id,
        rel_path,
        trust_rank,
        (&pages_dir, &journals_dir),
    )
}

/// Indexes one vault Markdown file with the `(pages_dir, journals_dir)` pair already read.
fn index_vault_file_in_dirs(
    idx: &SqliteSearchIndex,
    vault_root: &Path,
    vault_id: &[u8; 32],
    rel_path: &str,
    trust_rank: TrustRank,
    vault_dirs: (&str, &str),
) -> Result<GraphReindexPathResp, IndexError> {
    let in_marked = is_marked_vault(vault_root);
    let Some((text, mtime_ns)) = safe_read_vault_file(vault_root, rel_path)? else {
        let removed = remove_vault_file(idx, vault_id, rel_path)?;
        return Ok(GraphReindexPathResp {
            vault_id: *vault_id,
            graph_rev: next_graph_rev(idx, vault_id)?,
            blocks_indexed: 0,
            links_indexed: 0,
            props_indexed: 0,
            removed,
        });
    };
    let digest = *blake3::hash(text.as_bytes()).as_bytes();
    index_vault_text_in_dirs(
        idx, vault_id, rel_path, in_marked, &text, mtime_ns, digest, trust_rank, vault_dirs,
    )
}

/// Indexes pre-read vault Markdown content (used by both disk scans and unit tests).
///
/// Derives the page slug with the default `pages` and `journals` directories. Disk scans pass
/// the directories from `.srx/logseq.toml` through `index_vault_file` instead.
#[allow(clippy::too_many_arguments)]
pub fn index_vault_text(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    rel_path: &str,
    in_marked_vault: bool,
    text: &str,
    mtime_ns: i64,
    digest: [u8; 32],
    trust_rank: TrustRank,
) -> Result<GraphReindexPathResp, IndexError> {
    index_vault_text_in_dirs(
        idx,
        vault_id,
        rel_path,
        in_marked_vault,
        text,
        mtime_ns,
        digest,
        trust_rank,
        (DEFAULT_PAGES_DIR, DEFAULT_JOURNALS_DIR),
    )
}

/// Indexes pre-read vault Markdown content with an explicit `(pages_dir, journals_dir)` pair.
#[allow(clippy::too_many_arguments)]
fn index_vault_text_in_dirs(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    rel_path: &str,
    in_marked_vault: bool,
    text: &str,
    mtime_ns: i64,
    digest: [u8; 32],
    trust_rank: TrustRank,
    vault_dirs: (&str, &str),
) -> Result<GraphReindexPathResp, IndexError> {
    if !srx_policy::is_safe_vault_rel_path(rel_path) {
        return Err(IndexError::InvalidInput(format!(
            "unsafe vault relative path: {rel_path}"
        )));
    }
    let (slug, raw_title, namespace) =
        page_slug_from_rel_path(rel_path, vault_dirs.0, vault_dirs.1)?;
    let tree = parse_outliner(rel_path, in_marked_vault, text);
    let title = tree
        .page_properties
        .iter()
        .find(|p| p.key == "title" && !p.value.trim().is_empty())
        .map(|p| scrub_text(p.value.trim()))
        .unwrap_or(raw_title);
    let grammar_i64 = i64::from(tree.grammar as u8);
    let rank_i64 = i64::from(trust_rank as u8);
    let file_id = format!("{}{rel_path}", vault_doc_prefix(vault_id));

    let mut conn = idx.lock_conn()?;
    let tx = conn.transaction().map_err(storage_err)?;

    // Snapshot existing SRS review state before replacing page rows so SM-2 progress survives edits.
    #[derive(Clone)]
    struct SavedSrs {
        explicit_uuid: Option<String>,
        prompt_hash: [u8; 32],
        ord: i64,
        ease_bp: i64,
        interval_days: i64,
        repetitions: i64,
        lapses: i64,
        due_epoch_s: i64,
        last_rating: Option<String>,
    }
    let mut saved_srs: Vec<SavedSrs> = Vec::new();
    {
        let mut s_stmt = tx
            .prepare(
                "SELECT b.explicit_uuid, b.body_redacted, b.ord,
                        c.ease_bp, c.interval_days, c.repetitions, c.lapses, c.due_epoch_s, c.last_rating
                 FROM graph_srs_cards c
                 JOIN graph_blocks b ON b.vault_id = c.vault_id AND b.block_id = c.block_id
                 JOIN graph_pages p ON p.vault_id = b.vault_id AND p.page_id = b.page_id
                 WHERE c.vault_id = ?1 AND (p.slug = ?2 OR p.rel_path = ?3)",
            )
            .map_err(storage_err)?;
        let rows = s_stmt
            .query_map(params![&vault_id[..], &slug, rel_path], |r| {
                let body: String = r.get(1)?;
                Ok(SavedSrs {
                    explicit_uuid: r.get(0)?,
                    prompt_hash: *blake3::hash(body.as_bytes()).as_bytes(),
                    ord: r.get(2)?,
                    ease_bp: r.get(3)?,
                    interval_days: r.get(4)?,
                    repetitions: r.get(5)?,
                    lapses: r.get(6)?,
                    due_epoch_s: r.get(7)?,
                    last_rating: r.get(8)?,
                })
            })
            .map_err(storage_err)?;
        for item in rows.flatten() {
            saved_srs.push(item);
        }
    }

    tx.execute(
        "DELETE FROM graph_pages WHERE vault_id = ?1 AND (slug = ?2 OR rel_path = ?3)",
        params![&vault_id[..], &slug, rel_path],
    )
    .map_err(storage_err)?;
    let _ = tx.execute("DELETE FROM doc_fts WHERE file_id = ?1", params![&file_id]);
    let _ = tx.execute(
        "DELETE FROM doc_chunks WHERE file_id = ?1",
        params![&file_id],
    );

    tx.execute(
        "INSERT INTO graph_pages (vault_id, slug, title, namespace, grammar, rel_path, mtime_ns, blake3, trust_rank)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            &vault_id[..],
            &slug,
            &title,
            namespace.as_deref(),
            grammar_i64,
            rel_path,
            mtime_ns,
            &digest[..],
            rank_i64,
        ],
    )
    .map_err(storage_err)?;
    let page_id = tx.last_insert_rowid();

    let mut block_ids: Vec<i64> = Vec::with_capacity(tree.blocks.len());
    let mut new_block_meta: Vec<(i64, Option<String>, [u8; 32], i64)> =
        Vec::with_capacity(tree.blocks.len());
    let mut links_indexed: u32 = 0;
    let mut props_indexed: u32 = 0;

    for (ord, block) in tree.blocks.iter().enumerate() {
        let start = block.content_range.start.0 as usize;
        let end = (block.content_range.end.0 as usize).min(text.len());
        let raw_body = text.get(start..end).unwrap_or("");
        let body_redacted = scrub_text(raw_body);
        let parent_id = block.parent.and_then(|p| block_ids.get(p).copied());
        let task_kw = block.task_state.map(|t| t.as_keyword());
        let priority_i64 = block.priority.map(i64::from);
        let due_ns = block.due_ns();

        tx.execute(
            "INSERT INTO graph_blocks (vault_id, page_id, parent_id, ord, explicit_uuid, body_redacted, task_state, priority, due_ns, trust_rank)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &vault_id[..],
                page_id,
                parent_id,
                i64::try_from(ord).unwrap_or(0),
                block.explicit_uuid.as_deref(),
                &body_redacted,
                task_kw,
                priority_i64,
                due_ns,
                rank_i64,
            ],
        )
        .map_err(storage_err)?;
        let block_id = tx.last_insert_rowid();
        block_ids.push(block_id);
        let block_hash = *blake3::hash(body_redacted.as_bytes()).as_bytes();
        new_block_meta.push((
            block_id,
            block.explicit_uuid.clone(),
            block_hash,
            i64::try_from(ord).unwrap_or(0),
        ));

        // Reuse `doc_chunks` + `doc_fts` for lazy unlinked mention search.
        let line_start = i64::try_from(block.line_start.saturating_add(1)).unwrap_or(1);
        let line_end = i64::try_from(block.line_end.saturating_add(1)).unwrap_or(line_start);
        tx.execute(
            "INSERT INTO doc_chunks (file_id, symbol_id, line_start, line_end, content_hash, trust_rank, event_ns, retired, body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            params![
                &file_id,
                &slug,
                line_start,
                line_end,
                &block_hash[..],
                rank_i64,
                mtime_ns,
                &body_redacted,
            ],
        )
        .map_err(storage_err)?;
        let chunk_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO doc_fts (rowid, file_id, symbol_id, body) VALUES (?1, ?2, ?3, ?4)",
            params![chunk_id, &file_id, &slug, &body_redacted],
        )
        .map_err(storage_err)?;

        for link in &block.links {
            let (kind_str, dst_key) = match link.kind {
                OutlinerLinkKind::Page => (
                    "page",
                    normalize_page_slug(&link.target)
                        .unwrap_or_else(|_| link.target.to_ascii_lowercase()),
                ),
                OutlinerLinkKind::Tag => ("tag", link.target.to_ascii_lowercase()),
                OutlinerLinkKind::Alias => ("alias", link.target.to_ascii_lowercase()),
                OutlinerLinkKind::Block => ("block", link.target.clone()),
                OutlinerLinkKind::Plan => ("plan", link.target.clone()),
            };
            let _ = tx.execute(
                "INSERT OR IGNORE INTO graph_links (vault_id, src_block_id, dst_kind, dst_key)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&vault_id[..], block_id, kind_str, &dst_key],
            );
            links_indexed = links_indexed.saturating_add(1);
        }

        for prop in &block.properties {
            let type_str = match prop.prop_type {
                PropertyType::Text => "text",
                PropertyType::Number => "number",
                PropertyType::Date => "date",
                PropertyType::Bool => "bool",
                PropertyType::Url => {
                    if !is_safe_property_url(&prop.value) {
                        continue;
                    }
                    "url"
                }
                PropertyType::Ref => "ref",
            };
            let scrubbed_val = scrub_text(&prop.value);
            let num_val = if matches!(prop.prop_type, PropertyType::Number) {
                prop.value.parse::<f64>().ok()
            } else {
                None
            };
            let _ = tx.execute(
                "INSERT OR REPLACE INTO graph_props (vault_id, block_id, prop_key, prop_type, text_val, num_val)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &vault_id[..],
                    block_id,
                    &prop.key,
                    type_str,
                    &scrubbed_val,
                    num_val,
                ],
            );
            props_indexed = props_indexed.saturating_add(1);
        }
    }

    // Attach page-level front-matter properties (alias::, tags::, title::) to block 0 or a metadata block.
    if !tree.page_properties.is_empty() {
        let host_block_id = if let Some(&first_id) = block_ids.first() {
            first_id
        } else {
            tx.execute(
                "INSERT INTO graph_blocks (vault_id, page_id, parent_id, ord, explicit_uuid, body_redacted, task_state, priority, due_ns, trust_rank)
                 VALUES (?1, ?2, NULL, 0, NULL, '', NULL, NULL, NULL, ?3)",
                params![&vault_id[..], page_id, rank_i64],
            )
            .map_err(storage_err)?;
            tx.last_insert_rowid()
        };
        for prop in &tree.page_properties {
            let scrubbed_val = scrub_text(&prop.value);
            let _ = tx.execute(
                "INSERT OR REPLACE INTO graph_props (vault_id, block_id, prop_key, prop_type, text_val, num_val)
                 VALUES (?1, ?2, ?3, 'text', ?4, NULL)",
                params![&vault_id[..], host_block_id, &prop.key, &scrubbed_val],
            );
            props_indexed = props_indexed.saturating_add(1);
            if prop.key == "alias" || prop.key == "aliases" {
                for alias in prop.value.split(',') {
                    let a = alias.trim().to_ascii_lowercase();
                    if !a.is_empty() {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO graph_links (vault_id, src_block_id, dst_kind, dst_key)
                             VALUES (?1, ?2, 'alias', ?3)",
                            params![&vault_id[..], host_block_id, &a],
                        );
                        links_indexed = links_indexed.saturating_add(1);
                    }
                }
            }
            if prop.key == "tags" {
                for tag in prop.value.split(',') {
                    let t = tag.trim().trim_start_matches('#').to_ascii_lowercase();
                    if !t.is_empty() {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO graph_links (vault_id, src_block_id, dst_kind, dst_key)
                             VALUES (?1, ?2, 'tag', ?3)",
                            params![&vault_id[..], host_block_id, &t],
                        );
                        links_indexed = links_indexed.saturating_add(1);
                    }
                }
            }
        }
    }

    // Restore snapshotted SRS cards (match explicit_uuid first, then (hash, ord), then hash).
    let mut used_blocks = BTreeSet::new();
    for card in &saved_srs {
        let matched_id = card
            .explicit_uuid
            .as_deref()
            .and_then(|u| {
                new_block_meta
                    .iter()
                    .find(|(bid, eu, _, _)| !used_blocks.contains(bid) && eu.as_deref() == Some(u))
                    .map(|(bid, _, _, _)| *bid)
            })
            .or_else(|| {
                new_block_meta
                    .iter()
                    .find(|(bid, _, h, o)| {
                        !used_blocks.contains(bid) && *h == card.prompt_hash && *o == card.ord
                    })
                    .map(|(bid, _, _, _)| *bid)
            })
            .or_else(|| {
                new_block_meta
                    .iter()
                    .find(|(bid, _, h, _)| !used_blocks.contains(bid) && *h == card.prompt_hash)
                    .map(|(bid, _, _, _)| *bid)
            });
        if let Some(bid) = matched_id {
            used_blocks.insert(bid);
            let _ = tx.execute(
                "INSERT OR REPLACE INTO graph_srs_cards
                    (vault_id, block_id, ease_bp, interval_days, repetitions, lapses, due_epoch_s, last_rating)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &vault_id[..],
                    bid,
                    card.ease_bp,
                    card.interval_days,
                    card.repetitions,
                    card.lapses,
                    card.due_epoch_s,
                    card.last_rating.as_deref(),
                ],
            );
        }
    }

    tx.commit().map_err(storage_err)?;
    drop(conn);

    Ok(GraphReindexPathResp {
        vault_id: *vault_id,
        graph_rev: next_graph_rev(idx, vault_id)?,
        blocks_indexed: u32::try_from(block_ids.len()).unwrap_or(u32::MAX),
        links_indexed,
        props_indexed,
        removed: false,
    })
}

fn collect_vault_files_recursive(
    root: &Path,
    rel_prefix: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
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
        let name = entry.file_name().to_string_lossy().to_string();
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
            collect_vault_files_recursive(root, &rel, depth + 1, out);
        } else if meta.file_type().is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".md") || lower.ends_with(".org") {
                out.push(rel);
            }
        }
    }
}

/// Scans a marked File Graph recursively (honoring `.srx/logseq.toml` dirs) and prunes deleted files.
pub fn scan_vault(
    idx: &SqliteSearchIndex,
    vault_root: &Path,
    trust_rank: TrustRank,
    max_files: usize,
) -> Result<VaultScanSummary, IndexError> {
    let vault_id = compute_vault_id(vault_root);
    let mut summary = VaultScanSummary {
        vault_id,
        ..Default::default()
    };
    if !is_marked_vault(vault_root) {
        return Ok(summary);
    }

    let (pages_dir, journals_dir) = read_configured_vault_dirs(vault_root);
    let mut rel_paths = Vec::new();
    collect_vault_files_recursive(vault_root, &pages_dir, 0, &mut rel_paths);
    if journals_dir != pages_dir {
        collect_vault_files_recursive(vault_root, &journals_dir, 0, &mut rel_paths);
    }
    rel_paths.sort();
    rel_paths.dedup();

    let limit = max_files.max(1);
    let mut present = BTreeSet::new();
    for rel_path in rel_paths {
        if present.len() >= limit {
            summary.files_skipped += 1;
            continue;
        }
        present.insert(rel_path.clone());
        match index_vault_file_in_dirs(
            idx,
            vault_root,
            &vault_id,
            &rel_path,
            trust_rank,
            (&pages_dir, &journals_dir),
        ) {
            Ok(_) => summary.files_indexed += 1,
            Err(_) => summary.files_skipped += 1,
        }
    }

    // Prune indexed pages removed from disk.
    let existing_paths: Vec<String> = {
        let conn = idx.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT rel_path FROM graph_pages WHERE vault_id = ?1")
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(params![&vault_id[..]], |r| r.get::<_, String>(0))
            .map_err(storage_err)?;
        rows.flatten().collect()
    };
    for old_path in existing_paths {
        if !present.contains(&old_path) {
            let _ = remove_vault_file(idx, &vault_id, &old_path);
        }
    }

    summary.duplicate_uuids = find_duplicate_uuids(idx, &vault_id)?;
    Ok(summary)
}

/// Incrementally reconciles modified, new, and deleted vault files using `(rel_path, mtime_ns)`.
pub fn reconcile_vault_if_stale(
    idx: &SqliteSearchIndex,
    vault_root: &Path,
    trust_rank: TrustRank,
    max_files: usize,
) -> Result<VaultScanSummary, IndexError> {
    let vault_id = compute_vault_id(vault_root);
    let mut summary = VaultScanSummary {
        vault_id,
        ..Default::default()
    };
    if !is_marked_vault(vault_root) {
        return Ok(summary);
    }

    let (pages_dir, journals_dir) = read_configured_vault_dirs(vault_root);
    let mut rel_paths = Vec::new();
    collect_vault_files_recursive(vault_root, &pages_dir, 0, &mut rel_paths);
    if journals_dir != pages_dir {
        collect_vault_files_recursive(vault_root, &journals_dir, 0, &mut rel_paths);
    }
    rel_paths.sort();
    rel_paths.dedup();
    if rel_paths.len() > max_files.max(1) {
        rel_paths.truncate(max_files.max(1));
    }

    let indexed_mtimes: BTreeMap<String, i64> = {
        let conn = idx.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT rel_path, mtime_ns FROM graph_pages WHERE vault_id = ?1")
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(params![&vault_id[..]], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(storage_err)?;
        rows.flatten().collect()
    };

    let present: BTreeSet<String> = rel_paths.iter().cloned().collect();
    for rel_path in rel_paths {
        let full = vault_root.join(&rel_path);
        let disk_mtime = std::fs::symlink_metadata(&full)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        if indexed_mtimes.get(&rel_path).copied() == Some(disk_mtime) && disk_mtime != 0 {
            continue;
        }
        match index_vault_file_in_dirs(
            idx,
            vault_root,
            &vault_id,
            &rel_path,
            trust_rank,
            (&pages_dir, &journals_dir),
        ) {
            Ok(_) => summary.files_indexed += 1,
            Err(_) => summary.files_skipped += 1,
        }
    }

    for old_path in indexed_mtimes.keys() {
        if !present.contains(old_path) {
            let _ = remove_vault_file(idx, &vault_id, old_path);
        }
    }

    summary.duplicate_uuids = find_duplicate_uuids(idx, &vault_id)?;
    Ok(summary)
}

/// Finds duplicate `explicit_uuid` values across pages, keeping the smallest `rel_path`.
fn find_duplicate_uuids(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
) -> Result<Vec<String>, IndexError> {
    let conn = idx.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT b.explicit_uuid, p.rel_path
             FROM graph_blocks b
             JOIN graph_pages p ON p.page_id = b.page_id
             WHERE b.vault_id = ?1 AND b.explicit_uuid IS NOT NULL
             ORDER BY b.explicit_uuid ASC, p.rel_path ASC",
        )
        .map_err(storage_err)?;
    let rows = stmt
        .query_map(params![&vault_id[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(storage_err)?;
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut dups = Vec::new();
    for row in rows {
        let (uuid, rel_path) = row.map_err(storage_err)?;
        if let Some(winner) = seen.get(&uuid) {
            dups.push(format!(
                "duplicate id '{uuid}': kept '{winner}', ignored '{rel_path}'"
            ));
        } else {
            seen.insert(uuid, rel_path);
        }
    }
    Ok(dups)
}

pub(crate) fn next_graph_rev(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
) -> Result<u64, IndexError> {
    let conn = idx.lock_conn()?;
    let (pages, blocks, max_mtime, links, srs_count, max_due): (i64, i64, i64, i64, i64, i64) =
        conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE((SELECT COUNT(*) FROM graph_blocks WHERE vault_id = ?1), 0),
                COALESCE(MAX(mtime_ns), 0),
                COALESCE((SELECT COUNT(*) FROM graph_links WHERE vault_id = ?1), 0),
                COALESCE((SELECT COUNT(*) FROM graph_srs_cards WHERE vault_id = ?1), 0),
                COALESCE((SELECT MAX(due_epoch_s) FROM graph_srs_cards WHERE vault_id = ?1), 0)
             FROM graph_pages WHERE vault_id = ?1",
            params![&vault_id[..]],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .map_err(storage_err)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(vault_id);
    hasher.update(&pages.to_le_bytes());
    hasher.update(&blocks.to_le_bytes());
    hasher.update(&max_mtime.to_le_bytes());
    hasher.update(&links.to_le_bytes());
    hasher.update(&srs_count.to_le_bytes());
    hasher.update(&max_due.to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    Ok(u64::from_le_bytes(bytes))
}

/// Returns status and grammar counts for one vault partition (`CMD_GRAPH_STATUS`).
pub fn graph_status(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    worker_active: bool,
) -> Result<GraphStatusResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let conn = idx.lock_conn()?;
    let (page_count, bullet_count, prose_count): (i64, i64, i64) = conn
        .query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN grammar = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN grammar = 1 THEN 1 ELSE 0 END), 0)
             FROM graph_pages WHERE vault_id = ?1",
            params![&vault_id[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(storage_err)?;
    let block_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM graph_blocks WHERE vault_id = ?1",
            params![&vault_id[..]],
            |r| r.get(0),
        )
        .map_err(storage_err)?;
    Ok(GraphStatusResp {
        vault_id: *vault_id,
        graph_rev: rev,
        page_count: u64::try_from(page_count).unwrap_or(0),
        block_count: u64::try_from(block_count).unwrap_or(0),
        bullet_page_count: u64::try_from(bullet_count).unwrap_or(0),
        prose_page_count: u64::try_from(prose_count).unwrap_or(0),
        worker_active,
        fresh: true,
    })
}

/// Lists pages and journals with cursor pagination under `48 KiB` inline (`CMD_GRAPH_PAGE_LIST`).
pub fn graph_page_list(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    namespace_prefix: Option<&str>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<GraphPageListResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let cap = usize::try_from(limit.clamp(1, GRAPH_PAGE_MAX_ITEMS)).unwrap_or(50);
    let after = cursor.unwrap_or("");
    let conn = idx.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT slug, title, namespace, grammar, rel_path, trust_rank, blake3
             FROM graph_pages
             WHERE vault_id = ?1 AND slug > ?2
               AND (?3 IS NULL OR COALESCE(namespace, '') LIKE ?3 || '%')
             ORDER BY slug ASC
             LIMIT ?4",
        )
        .map_err(storage_err)?;
    let fetch = i64::try_from(cap.saturating_add(1)).unwrap_or(51);
    let rows = stmt
        .query_map(
            params![&vault_id[..], after, namespace_prefix, fetch],
            |r| {
                let digest_vec: Vec<u8> = r.get(6)?;
                let mut blake3_bytes = [0u8; 32];
                if digest_vec.len() == 32 {
                    blake3_bytes.copy_from_slice(&digest_vec);
                }
                Ok(GraphPageSummary {
                    slug: r.get(0)?,
                    title: r.get(1)?,
                    namespace: r.get(2)?,
                    grammar: u8::try_from(r.get::<_, i64>(3)?)
                        .unwrap_or(DocumentGrammar::ProseSections as u8),
                    rel_path: r.get(4)?,
                    trust_rank: trust_rank_val(r.get(5)?),
                    blake3: blake3_bytes,
                })
            },
        )
        .map_err(storage_err)?;

    let mut pages = Vec::new();
    let mut byte_budget = 0usize;
    let mut has_more = false;
    for row in rows {
        let item = row.map_err(storage_err)?;
        let est = item.slug.len() + item.title.len() + item.rel_path.len() + 96;
        if pages.len() >= cap || byte_budget.saturating_add(est) > MAX_CLIENT_INLINE_PAGE_BYTES {
            has_more = true;
            break;
        }
        byte_budget = byte_budget.saturating_add(est);
        pages.push(item);
    }
    let next_cursor = has_more
        .then(|| pages.last().map(|p| p.slug.clone()))
        .flatten();
    Ok(GraphPageListResp {
        graph_rev: rev,
        pages,
        next_cursor,
        has_more,
        cas_overflow_digest: None,
    })
}

/// Returns linked backlinks and optional lazy FTS5 unlinked mentions (`<= 100` hits).
pub fn graph_backlinks(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    target_slug: &str,
    include_unlinked: bool,
    limit: u32,
) -> Result<GraphBacklinksResp, IndexError> {
    graph_backlinks_paged(idx, vault_id, target_slug, include_unlinked, None, limit)
}

/// Paginated variant of [`graph_backlinks`] supporting cursor continuation (`offset:<n>`).
pub fn graph_backlinks_paged(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    target_slug: &str,
    include_unlinked: bool,
    cursor: Option<&str>,
    limit: u32,
) -> Result<GraphBacklinksResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let norm = normalize_page_slug(target_slug)
        .map_err(|e| IndexError::InvalidInput(format!("invalid target slug: {e}")))?;
    let cap = usize::try_from(limit.clamp(1, DEFAULT_MAX_UNLINKED_HITS)).unwrap_or(50);
    let offset = cursor
        .and_then(|c| c.strip_prefix("offset:"))
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let conn = idx.lock_conn()?;
    // Expand reverse alias:: declarations (e.g. querying "mvp" finds canonical page "arch").
    let mut canonical_slugs: Vec<String> = vec![norm.clone()];
    {
        let mut c_stmt = conn
            .prepare(
                "SELECT DISTINCT LOWER(p.slug)
                 FROM graph_links l
                 JOIN graph_blocks b ON b.block_id = l.src_block_id AND b.vault_id = l.vault_id
                 JOIN graph_pages p ON p.page_id = b.page_id AND p.vault_id = b.vault_id
                 JOIN graph_props gp ON gp.vault_id = b.vault_id AND gp.block_id = b.block_id
                    AND LOWER(gp.prop_key) IN ('alias', 'aliases')
                 WHERE l.vault_id = ?1 AND l.dst_kind = 'alias' AND LOWER(l.dst_key) = ?2",
            )
            .map_err(storage_err)?;
        let rows = c_stmt
            .query_map(params![&vault_id[..], &norm], |r| r.get::<_, String>(0))
            .map_err(storage_err)?;
        for s in rows.flatten() {
            if !canonical_slugs.contains(&s) {
                canonical_slugs.push(s);
            }
        }
    }

    // Collect canonical slugs plus any alias:: keys declared on those canonical pages.
    let mut aliases: Vec<String> = canonical_slugs.clone();
    {
        let canon_ph = (0..canonical_slugs.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let a_sql = format!(
            "SELECT DISTINCT LOWER(l.dst_key)
             FROM graph_links l
             JOIN graph_blocks b ON b.block_id = l.src_block_id AND b.vault_id = l.vault_id
             JOIN graph_pages p ON p.page_id = b.page_id AND p.vault_id = b.vault_id
             JOIN graph_props gp ON gp.vault_id = b.vault_id AND gp.block_id = b.block_id
                AND LOWER(gp.prop_key) IN ('alias', 'aliases')
             WHERE l.vault_id = ?1 AND l.dst_kind = 'alias' AND LOWER(p.slug) IN ({canon_ph})"
        );
        let mut a_bind: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Blob(vault_id.to_vec())];
        for s in &canonical_slugs {
            a_bind.push(rusqlite::types::Value::Text(s.clone()));
        }
        let mut a_stmt = conn.prepare(&a_sql).map_err(storage_err)?;
        let rows = a_stmt
            .query_map(rusqlite::params_from_iter(a_bind.iter()), |r| {
                r.get::<_, String>(0)
            })
            .map_err(storage_err)?;
        for a in rows.flatten() {
            if !aliases.contains(&a) {
                aliases.push(a);
            }
        }
    }

    let placeholders = (0..aliases.len())
        .map(|i| format!("?{}", i + 2))
        .collect::<Vec<_>>()
        .join(", ");
    let canon_start = aliases.len() + 2;
    let canon_placeholders = (0..canonical_slugs.len())
        .map(|i| format!("?{}", canon_start + i))
        .collect::<Vec<_>>()
        .join(", ");
    let limit_idx = canon_start + canonical_slugs.len();
    let offset_idx = limit_idx + 1;
    let sql = format!(
        "SELECT DISTINCT p.slug, p.rel_path, b.ord, b.explicit_uuid, b.body_redacted, b.trust_rank
         FROM graph_links l
         JOIN graph_blocks b ON b.block_id = l.src_block_id
         JOIN graph_pages p ON p.page_id = b.page_id
         WHERE l.vault_id = ?1 AND l.dst_kind IN ('page','tag','alias') AND LOWER(l.dst_key) IN ({placeholders})
           AND NOT (
               l.dst_kind = 'alias'
               AND LOWER(p.slug) IN ({canon_placeholders})
               AND EXISTS (
                   SELECT 1 FROM graph_props gp
                   WHERE gp.vault_id = b.vault_id
                     AND gp.block_id = b.block_id
                     AND LOWER(gp.prop_key) IN ('alias', 'aliases')
               )
           )
         ORDER BY p.slug ASC, b.ord ASC
         LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
    );
    let mut bind: Vec<rusqlite::types::Value> =
        vec![rusqlite::types::Value::Blob(vault_id.to_vec())];
    for a in &aliases {
        bind.push(rusqlite::types::Value::Text(a.clone()));
    }
    for s in &canonical_slugs {
        bind.push(rusqlite::types::Value::Text(s.clone()));
    }
    bind.push(rusqlite::types::Value::Integer(
        i64::try_from(cap.saturating_add(1)).unwrap_or(51),
    ));
    bind.push(rusqlite::types::Value::Integer(
        i64::try_from(offset).unwrap_or(0),
    ));

    let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
            Ok(GraphBacklinkHit {
                src_slug: r.get(0)?,
                src_rel_path: r.get(1)?,
                ord: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                explicit_uuid: r.get(3)?,
                snippet_redacted: r.get(4)?,
                linked: true,
                trust_rank: trust_rank_val(r.get(5)?),
            })
        })
        .map_err(storage_err)?;

    let mut hits = Vec::new();
    let mut linked_bodies = BTreeSet::new();
    let mut has_more = false;
    for row in rows {
        let hit = row.map_err(storage_err)?;
        if hits.len() >= cap {
            has_more = true;
            break;
        }
        linked_bodies.insert((hit.src_slug.clone(), hit.snippet_redacted.clone()));
        hits.push(hit);
    }

    if include_unlinked {
        let prefix = vault_doc_prefix(vault_id);
        let safe_phrase = format!("\"{}\"", norm.replace('"', ""));
        let unlinked_cap = usize::try_from(DEFAULT_MAX_UNLINKED_HITS).unwrap_or(100);
        // `index_vault_text` deletes the file rows and then writes one `doc_chunks` row per block,
        // in block order, in one transaction. The rank of a chunk among the rows of its file is
        // the `graph_blocks.ord` of its block, so linked and unlinked hits use one ordinal.
        let mut fts_stmt = conn
            .prepare(
                "WITH hits AS MATERIALIZED (
                     SELECT c.chunk_id, c.file_id, c.symbol_id, c.body, c.trust_rank
                     FROM doc_fts
                     JOIN doc_chunks c ON c.chunk_id = doc_fts.rowid
                     WHERE doc_fts MATCH ?1 AND c.file_id LIKE ?2 || '%'
                     LIMIT ?3
                 ),
                 ords AS (
                     SELECT chunk_id,
                            ROW_NUMBER() OVER (PARTITION BY file_id ORDER BY chunk_id) - 1 AS ord
                     FROM doc_chunks
                     WHERE file_id IN (SELECT file_id FROM hits)
                 )
                 SELECT h.file_id, h.symbol_id, o.ord, h.body, h.trust_rank
                 FROM hits h
                 JOIN ords o ON o.chunk_id = h.chunk_id
                 ORDER BY h.chunk_id",
            )
            .map_err(storage_err)?;
        let fts_rows = fts_stmt
            .query_map(
                params![
                    &safe_phrase,
                    &prefix,
                    i64::try_from(unlinked_cap).unwrap_or(100)
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .map_err(storage_err)?;
        let mut added_unlinked = 0usize;
        for row in fts_rows {
            if added_unlinked >= unlinked_cap {
                has_more = true;
                break;
            }
            let (file_id, sym, block_ord, body, rank) = row.map_err(storage_err)?;
            let src_slug = sym.unwrap_or_default();
            if src_slug == norm || linked_bodies.contains(&(src_slug.clone(), body.clone())) {
                continue;
            }
            let rel = file_id.strip_prefix(&prefix).unwrap_or(&file_id).to_owned();
            hits.push(GraphBacklinkHit {
                src_slug,
                src_rel_path: rel,
                ord: u32::try_from(block_ord).unwrap_or(0),
                explicit_uuid: None,
                snippet_redacted: body,
                linked: false,
                trust_rank: trust_rank_val(rank),
            });
            added_unlinked += 1;
        }
    }

    let next_cursor = has_more.then(|| format!("offset:{}", offset.saturating_add(cap)));
    Ok(GraphBacklinksResp {
        graph_rev: rev,
        hits,
        next_cursor,
        has_more,
        cas_overflow_digest: None,
    })
}

/// Resolves `[[page]]`, `((block-uuid))` (cycle cap `4`, `min(TrustRank)`), or `[[plan/...]]`.
pub fn graph_resolve_ref(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    ref_expr: &str,
    max_depth: u8,
) -> Result<GraphResolveRefResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let trimmed = ref_expr.trim();
    let depth_limit = max_depth.clamp(1, MAX_TRANSCLUSION_DEPTH);

    if let Some(inner) = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
    {
        if inner.to_ascii_lowercase().starts_with("plan/") {
            return Ok(GraphResolveRefResp {
                graph_rev: rev,
                target: Some(GraphRefTarget {
                    kind: String::from("plan"),
                    slug: inner.to_owned(),
                    rel_path: inner.to_owned(),
                    ord: 0,
                    read_only: true,
                    trust_rank: TrustRank::RepoUnverified,
                    body_redacted: format!("Read-only plan link: {inner}"),
                }),
                effective_trust_rank: TrustRank::RepoUnverified,
                diagnostic: None,
            });
        }
        let slug = normalize_page_slug(inner)
            .map_err(|e| IndexError::InvalidInput(format!("invalid page ref: {e}")))?;
        let conn = idx.lock_conn()?;
        let row: Option<(i64, String, String, i64)> = conn
            .query_row(
                "SELECT page_id, slug, rel_path, trust_rank FROM graph_pages WHERE vault_id = ?1 AND LOWER(slug) = ?2",
                params![&vault_id[..], &slug],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(storage_err)?
            .or_else(|| {
                conn.query_row(
                    "SELECT p.page_id, p.slug, p.rel_path, p.trust_rank
                     FROM graph_links l
                     JOIN graph_blocks b ON b.block_id = l.src_block_id AND b.vault_id = l.vault_id
                     JOIN graph_pages p ON p.page_id = b.page_id AND p.vault_id = b.vault_id
                     WHERE l.vault_id = ?1 AND l.dst_kind = 'alias' AND LOWER(l.dst_key) = ?2
                     LIMIT 1",
                    params![&vault_id[..], &slug],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .ok()
                .flatten()
            });
        let Some((page_id, s, rel, rank_raw)) = row else {
            return Ok(GraphResolveRefResp {
                graph_rev: rev,
                target: None,
                effective_trust_rank: TrustRank::UntrustedExternal,
                diagnostic: Some(format!("page not found: {slug}")),
            });
        };
        let mut body_out = String::new();
        {
            let mut b_stmt = conn
                .prepare(
                    "SELECT body_redacted FROM graph_blocks WHERE vault_id = ?1 AND page_id = ?2 ORDER BY ord ASC",
                )
                .map_err(storage_err)?;
            let lines = b_stmt
                .query_map(params![&vault_id[..], page_id], |r| r.get::<_, String>(0))
                .map_err(storage_err)?;
            for line in lines.flatten() {
                if body_out.len().saturating_add(line.len() + 3) > MAX_CLIENT_INLINE_PAGE_BYTES {
                    break;
                }
                if !body_out.is_empty() {
                    body_out.push('\n');
                }
                body_out.push_str("- ");
                body_out.push_str(&line);
            }
        }
        let rank = trust_rank_val(rank_raw);
        return Ok(GraphResolveRefResp {
            graph_rev: rev,
            target: Some(GraphRefTarget {
                kind: String::from("page"),
                slug: s,
                rel_path: rel,
                ord: 0,
                read_only: false,
                trust_rank: rank,
                body_redacted: body_out,
            }),
            effective_trust_rank: rank,
            diagnostic: None,
        });
    }

    let uuid = trimmed
        .strip_prefix("((")
        .and_then(|s| s.strip_suffix("))"))
        .unwrap_or(trimmed);

    let conn = idx.lock_conn()?;
    struct ExpandCtx<'a> {
        conn: &'a rusqlite::Connection,
        vault_id: &'a [u8; 32],
        depth_limit: u8,
        visited: BTreeSet<String>,
        min_rank: TrustRank,
        diagnostic: Option<String>,
    }

    fn expand_block_ref(
        ctx: &mut ExpandCtx<'_>,
        uuid: &str,
        hop: u8,
    ) -> Result<Option<GraphRefTarget>, IndexError> {
        if !ctx.visited.insert(uuid.to_owned()) {
            ctx.diagnostic = Some(format!("transclusion cycle detected at '{uuid}'"));
            return Ok(None);
        }
        let row: Option<(String, String, i64, String, i64)> = ctx
            .conn
            .query_row(
                "SELECT p.slug, p.rel_path, b.ord, b.body_redacted, b.trust_rank
                 FROM graph_blocks b
                 JOIN graph_pages p ON p.page_id = b.page_id
                 WHERE b.vault_id = ?1 AND b.explicit_uuid = ?2
                 ORDER BY p.rel_path ASC
                 LIMIT 1",
                params![&ctx.vault_id[..], uuid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((slug, rel, ord, body, rank_raw)) = row else {
            if hop == 0 {
                ctx.diagnostic = Some(format!("block ref not found: {uuid}"));
                ctx.min_rank = TrustRank::UntrustedExternal;
            }
            ctx.visited.remove(uuid);
            return Ok(None);
        };
        let rank = trust_rank_val(rank_raw);
        if rank < ctx.min_rank {
            ctx.min_rank = rank;
        }
        let mut expanded = String::with_capacity(body.len());
        let mut rest = body.as_str();
        while let Some(open) = rest.find("((") {
            expanded.push_str(&rest[..open]);
            let after = &rest[open + 2..];
            let Some(close) = after.find("))") else {
                expanded.push_str(&rest[open..]);
                rest = "";
                break;
            };
            let ref_id = &after[..close];
            if hop >= ctx.depth_limit {
                ctx.diagnostic = Some(format!(
                    "transclusion depth cap ({}) reached at '{uuid}'",
                    ctx.depth_limit
                ));
                expanded.push_str("((");
                expanded.push_str(ref_id);
                expanded.push_str("))");
            } else if let Some(child) = expand_block_ref(ctx, ref_id, hop + 1)? {
                if expanded.len().saturating_add(child.body_redacted.len())
                    <= MAX_CLIENT_INLINE_PAGE_BYTES
                {
                    expanded.push_str(&child.body_redacted);
                }
            } else {
                expanded.push_str("((");
                expanded.push_str(ref_id);
                expanded.push_str("))");
            }
            rest = &after[close + 2..];
        }
        expanded.push_str(rest);
        ctx.visited.remove(uuid);
        Ok(Some(GraphRefTarget {
            kind: String::from("block"),
            slug,
            rel_path: rel,
            ord: u32::try_from(ord).unwrap_or(0),
            read_only: false,
            trust_rank: rank,
            body_redacted: expanded,
        }))
    }

    let mut ctx = ExpandCtx {
        conn: &conn,
        vault_id,
        depth_limit,
        visited: BTreeSet::new(),
        min_rank: TrustRank::OperatorSigned,
        diagnostic: None,
    };
    let first_target = expand_block_ref(&mut ctx, uuid, 0)?;

    Ok(GraphResolveRefResp {
        graph_rev: rev,
        target: first_target,
        effective_trust_rank: ctx.min_rank,
        diagnostic: ctx.diagnostic,
    })
}

/// Returns a 1–2 hop neighbor tree around `center_slug` (`CMD_GRAPH_NEIGHBORS`).
pub fn graph_neighbors(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    center_slug: &str,
    depth: u8,
    limit: u32,
) -> Result<GraphNeighborsResp, IndexError> {
    graph_neighbors_paged(idx, vault_id, center_slug, depth, None, limit)
}

/// Paginated variant of [`graph_neighbors`].
pub fn graph_neighbors_paged(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    center_slug: &str,
    depth: u8,
    cursor: Option<&str>,
    limit: u32,
) -> Result<GraphNeighborsResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let center = normalize_page_slug(center_slug)
        .map_err(|e| IndexError::InvalidInput(format!("invalid center slug: {e}")))?;
    let max_hop = depth.clamp(1, 2);
    let max_nodes = usize::try_from(limit.clamp(1, GRAPH_PAGE_MAX_ITEMS)).unwrap_or(100);
    let _skip = cursor;

    let conn = idx.lock_conn()?;
    let mut visited: BTreeMap<String, u8> = BTreeMap::new();
    let mut queue: VecDeque<(String, u8)> = VecDeque::new();
    let mut nodes: Vec<GraphNeighborNode> = Vec::new();
    let mut edges: Vec<GraphNeighborEdge> = Vec::new();

    visited.insert(center.clone(), 0);
    queue.push_back((center, 0));

    while let Some((slug, hop)) = queue.pop_front() {
        if nodes.len() >= max_nodes {
            break;
        }
        let page_row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT title, grammar, trust_rank FROM graph_pages WHERE vault_id = ?1 AND slug = ?2",
                params![&vault_id[..], &slug],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let (title, grammar, rank) = match page_row {
            Some((t, g, r)) => (t, u8::try_from(g).unwrap_or(1), trust_rank_val(r)),
            None => (slug.clone(), 1, TrustRank::UntrustedExternal),
        };
        nodes.push(GraphNeighborNode {
            slug: slug.clone(),
            title,
            hop,
            grammar,
            trust_rank: rank,
        });
        if hop >= max_hop {
            continue;
        }

        let mut out_stmt = conn
            .prepare(
                "SELECT DISTINCT l.dst_kind, l.dst_key
                 FROM graph_links l
                 JOIN graph_blocks b ON b.block_id = l.src_block_id
                 JOIN graph_pages p ON p.page_id = b.page_id
                 WHERE l.vault_id = ?1 AND p.slug = ?2 AND l.dst_kind IN ('page','tag','plan')",
            )
            .map_err(storage_err)?;
        let out_rows = out_stmt
            .query_map(params![&vault_id[..], &slug], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(storage_err)?;
        for row in out_rows {
            let (kind, dst) = row.map_err(storage_err)?;
            edges.push(GraphNeighborEdge {
                src_slug: slug.clone(),
                dst_slug: dst.clone(),
                kind,
            });
            if !visited.contains_key(&dst) {
                visited.insert(dst.clone(), hop + 1);
                queue.push_back((dst, hop + 1));
            }
        }

        let mut in_stmt = conn
            .prepare(
                "SELECT DISTINCT p.slug, l.dst_kind
                 FROM graph_links l
                 JOIN graph_blocks b ON b.block_id = l.src_block_id
                 JOIN graph_pages p ON p.page_id = b.page_id
                 WHERE l.vault_id = ?1 AND l.dst_key = ?2 AND l.dst_kind IN ('page','tag')",
            )
            .map_err(storage_err)?;
        let in_rows = in_stmt
            .query_map(params![&vault_id[..], &slug], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(storage_err)?;
        for row in in_rows {
            let (src, kind) = row.map_err(storage_err)?;
            edges.push(GraphNeighborEdge {
                src_slug: src.clone(),
                dst_slug: slug.clone(),
                kind,
            });
            if !visited.contains_key(&src) {
                visited.insert(src.clone(), hop + 1);
                queue.push_back((src, hop + 1));
            }
        }
    }

    let has_more = !queue.is_empty();
    let next_cursor = has_more
        .then(|| nodes.last().map(|n| n.slug.clone()))
        .flatten();
    Ok(GraphNeighborsResp {
        graph_rev: rev,
        nodes,
        edges,
        next_cursor,
        has_more,
        cas_overflow_digest: None,
    })
}

fn storage_err(e: rusqlite::Error) -> IndexError {
    IndexError::Storage {
        detail: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OfflineEmbedder;
    use std::sync::Arc;

    fn test_idx() -> SqliteSearchIndex {
        SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("in-memory index: {e}"))
    }

    #[test]
    fn bare_pages_directory_is_not_a_marked_vault() {
        let dir = std::env::temp_dir().join(format!("srx-next-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::write(dir.join("pages/index.md"), "- nextjs route\n");
        assert!(!is_marked_vault(&dir));
        let idx = test_idx();
        let summary = scan_vault(&idx, &dir, TrustRank::RepoUnverified, 100)
            .unwrap_or_else(|e| panic!("scan: {e}"));
        assert_eq!(summary.files_indexed, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_vault_isolation_secret_scrub_and_duplicate_uuid_tie_break() {
        let idx = test_idx();
        let v1 = [1u8; 32];
        let v2 = [2u8; 32];
        let d1 = [10u8; 32];
        let d2 = [11u8; 32];
        let d3 = [12u8; 32];

        let _ = index_vault_text(
            &idx,
            &v1,
            "journals/2026_12_26.md",
            true,
            "- TODO Check [[Arch]] token sk-ant-api03-1234567890abcdefghijklmnop\n  id:: dup-1\n",
            100,
            d1,
            TrustRank::OperatorSigned,
        )
        .unwrap_or_else(|e| panic!("index v1 a: {e}"));
        let _ = index_vault_text(
            &idx,
            &v1,
            "pages/arch.md",
            true,
            "- Design notes referencing ((dup-1))\n  id:: dup-1\n",
            101,
            d2,
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index v1 b: {e}"));
        let _ = index_vault_text(
            &idx,
            &v2,
            "pages/arch.md",
            true,
            "- Separate vault page\n",
            102,
            d3,
            TrustRank::UntrustedExternal,
        )
        .unwrap_or_else(|e| panic!("index v2: {e}"));

        let st1 = graph_status(&idx, &v1, true).unwrap_or_else(|e| panic!("status v1: {e}"));
        let st2 = graph_status(&idx, &v2, true).unwrap_or_else(|e| panic!("status v2: {e}"));
        assert_eq!(st1.page_count, 2);
        assert_eq!(st2.page_count, 1);

        let bl = graph_backlinks(&idx, &v1, "arch", false, 50)
            .unwrap_or_else(|e| panic!("backlinks: {e}"));
        assert_eq!(bl.hits.len(), 1);
        assert!(!bl.hits[0].snippet_redacted.contains("sk-ant-api03-"));

        let dups = find_duplicate_uuids(&idx, &v1).unwrap_or_else(|e| panic!("dups: {e}"));
        assert_eq!(dups.len(), 1);
        assert!(dups[0].contains("journals/2026_12_26.md"));

        let neighbors =
            graph_neighbors(&idx, &v1, "arch", 1, 50).unwrap_or_else(|e| panic!("neighbors: {e}"));
        assert!(neighbors.nodes.iter().any(|n| n.slug == "2026_12_26"));
    }

    #[test]
    fn transclusion_cycle_and_depth_cap_halt_and_lower_trust() {
        let idx = test_idx();
        let v = [7u8; 32];
        let _ = index_vault_text(
            &idx,
            &v,
            "pages/a.md",
            true,
            "- Top ((u2))\n  id:: u1\n",
            1,
            [1u8; 32],
            TrustRank::OperatorSigned,
        );
        let _ = index_vault_text(
            &idx,
            &v,
            "pages/b.md",
            true,
            "- Mid ((u1))\n  id:: u2\n",
            2,
            [2u8; 32],
            TrustRank::UntrustedExternal,
        );
        let resolved =
            graph_resolve_ref(&idx, &v, "((u1))", 4).unwrap_or_else(|e| panic!("resolve: {e}"));
        assert_eq!(resolved.effective_trust_rank, TrustRank::UntrustedExternal);
        assert!(
            resolved
                .diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("cycle"))
        );
    }

    #[test]
    fn safe_read_vault_file_rejects_symlinks_and_oversized_entries() {
        let root = std::env::temp_dir().join(format!(
            "srx-index-safe-read-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let vault = root.join("vault");
        let outside = root.join("outside");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        std::fs::write(outside.join("secret.md"), "secret").unwrap_or_else(|e| panic!("w: {e}"));
        std::fs::write(
            vault.join("pages/big.md"),
            vec![b'a'; MAX_OUTLINER_BYTES + 1],
        )
        .unwrap_or_else(|e| panic!("w big: {e}"));

        assert!(matches!(
            safe_read_vault_file(&vault, "pages/big.md"),
            Err(IndexError::InvalidInput(_))
        ));
        assert!(matches!(
            safe_read_vault_file(&vault, "missing/note.md"),
            Ok(None)
        ));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.md"), vault.join("pages/link.md"))
                .unwrap_or_else(|e| panic!("symlink leaf: {e}"));
            assert!(matches!(
                safe_read_vault_file(&vault, "pages/link.md"),
                Err(IndexError::InvalidInput(_))
            ));

            std::os::unix::fs::symlink(&outside, vault.join("linked_dir"))
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(matches!(
                safe_read_vault_file(&vault, "linked_dir/secret.md"),
                Err(IndexError::InvalidInput(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn namespace_slug_and_reconcile_if_stale_tracks_edits_and_deletions() {
        let root = std::env::temp_dir().join(format!(
            "srx-index-ns-reconcile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(root.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::write(root.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write marker: {e}"));
        std::fs::write(
            root.join("pages/Project___Design.md"),
            "- Architecture overview\n- Key decisions\n",
        )
        .unwrap_or_else(|e| panic!("write ns page: {e}"));
        std::fs::write(root.join("pages/Index.md"), "- See [[Project/Design]]\n")
            .unwrap_or_else(|e| panic!("write index: {e}"));

        let idx = test_idx();
        let summary = reconcile_vault_if_stale(&idx, &root, TrustRank::RepoUnverified, 100)
            .unwrap_or_else(|e| panic!("reconcile 1: {e}"));
        assert_eq!(summary.files_indexed, 2);

        let resolved = graph_resolve_ref(&idx, &summary.vault_id, "[[Project/Design]]", 4)
            .unwrap_or_else(|e| panic!("resolve: {e}"));
        let target = resolved.target.unwrap_or_else(|| panic!("resolved target"));
        assert_eq!(target.slug, "project/design");
        assert!(!target.body_redacted.is_empty());
        assert!(target.body_redacted.contains("Architecture overview"));

        let bl = graph_backlinks(&idx, &summary.vault_id, "project/design", false, 50)
            .unwrap_or_else(|e| panic!("backlinks: {e}"));
        assert_eq!(bl.hits.len(), 1);
        assert_eq!(bl.hits[0].src_slug, "index");

        std::fs::remove_file(root.join("pages/Index.md"))
            .unwrap_or_else(|e| panic!("remove index: {e}"));
        let _ = reconcile_vault_if_stale(&idx, &root, TrustRank::RepoUnverified, 100)
            .unwrap_or_else(|e| panic!("reconcile 2: {e}"));
        let bl_after = graph_backlinks(&idx, &summary.vault_id, "project/design", false, 50)
            .unwrap_or_else(|e| panic!("backlinks after delete: {e}"));
        assert!(bl_after.hits.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_pages_directory_yields_bare_slugs_and_resolves_links() {
        let root = std::env::temp_dir().join(format!(
            "srx-index-custom-dirs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(root.join("notes")).unwrap_or_else(|e| panic!("mkdir notes: {e}"));
        std::fs::create_dir_all(root.join("daily")).unwrap_or_else(|e| panic!("mkdir daily: {e}"));
        std::fs::write(root.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write marker: {e}"));
        std::fs::write(
            root.join(".srx/logseq.toml"),
            "[outliner]\npages_directory = \"notes\"\njournals_directory = \"daily\"\n",
        )
        .unwrap_or_else(|e| panic!("write cfg: {e}"));
        std::fs::write(root.join("notes/Foo.md"), "- hello\n")
            .unwrap_or_else(|e| panic!("write foo: {e}"));
        std::fs::write(root.join("notes/Bar.md"), "- see [[Foo]]\n")
            .unwrap_or_else(|e| panic!("write bar: {e}"));
        std::fs::write(root.join("daily/2026_12_26.md"), "- daily note\n")
            .unwrap_or_else(|e| panic!("write journal: {e}"));

        let idx = test_idx();
        let summary = reconcile_vault_if_stale(&idx, &root, TrustRank::RepoUnverified, 100)
            .unwrap_or_else(|e| panic!("reconcile: {e}"));
        assert_eq!(summary.files_indexed, 3);
        let v = summary.vault_id;

        let resolved =
            graph_resolve_ref(&idx, &v, "[[Foo]]", 4).unwrap_or_else(|e| panic!("resolve: {e}"));
        let target = resolved
            .target
            .unwrap_or_else(|| panic!("resolve [[Foo]]: {:?}", resolved.diagnostic));
        assert_eq!(target.slug, "foo");
        assert_eq!(target.rel_path, "notes/Foo.md");

        let bl = graph_backlinks(&idx, &v, "foo", false, 50)
            .unwrap_or_else(|e| panic!("backlinks: {e}"));
        assert_eq!(bl.hits.len(), 1, "hits={:?}", bl.hits);
        assert_eq!(bl.hits[0].src_slug, "bar");

        let neighbors =
            graph_neighbors(&idx, &v, "bar", 1, 50).unwrap_or_else(|e| panic!("neighbors: {e}"));
        let foo_node = neighbors
            .nodes
            .iter()
            .find(|n| n.slug == "foo")
            .unwrap_or_else(|| panic!("foo node missing: {:?}", neighbors.nodes));
        assert_ne!(foo_node.trust_rank, TrustRank::UntrustedExternal);

        let journal = graph_resolve_ref(&idx, &v, "[[2026_12_26]]", 4)
            .unwrap_or_else(|e| panic!("resolve journal: {e}"));
        let journal_slug = journal.target.as_ref().map(|t| t.slug.as_str());
        assert_eq!(journal_slug, Some("2026_12_26"), "{:?}", journal.diagnostic);

        let pages =
            graph_page_list(&idx, &v, None, None, 50).unwrap_or_else(|e| panic!("page list: {e}"));
        assert_eq!(pages.pages.len(), 3);
        assert!(
            pages.pages.iter().all(|p| p.namespace.is_none()),
            "pages={:?}",
            pages.pages
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn alias_declaration_does_not_create_self_backlink_and_resolves_cross_page_links() {
        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open index: {e}"));
        let v = compute_vault_id(Path::new("/tmp/alias-backlink-test"));
        let arch = "alias:: mvp\n- Architecture doc\n";
        let notes = "- Uses [[mvp]] and [see]([[arch]])\n";
        index_vault_text(
            &idx,
            &v,
            "pages/arch.md",
            true,
            arch,
            1,
            *blake3::hash(arch.as_bytes()).as_bytes(),
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index arch: {e}"));
        index_vault_text(
            &idx,
            &v,
            "pages/notes.md",
            true,
            notes,
            2,
            *blake3::hash(notes.as_bytes()).as_bytes(),
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index notes: {e}"));

        let bl_arch = graph_backlinks(&idx, &v, "arch", false, 50)
            .unwrap_or_else(|e| panic!("backlinks arch: {e}"));
        assert!(
            bl_arch.hits.iter().any(|h| h.src_slug == "notes"),
            "hits={:?}",
            bl_arch.hits
        );
        assert!(
            !bl_arch.hits.iter().any(|h| h.src_slug == "arch"),
            "alias declaration must not self-backlink: {:?}",
            bl_arch.hits
        );

        let bl_mvp = graph_backlinks(&idx, &v, "mvp", false, 50)
            .unwrap_or_else(|e| panic!("backlinks mvp: {e}"));
        assert!(
            bl_mvp.hits.iter().any(|h| h.src_slug == "notes"),
            "hits={:?}",
            bl_mvp.hits
        );
        assert!(
            !bl_mvp.hits.iter().any(|h| h.src_slug == "arch"),
            "alias declaration must not self-backlink on alias query: {:?}",
            bl_mvp.hits
        );
    }

    #[test]
    fn unlinked_mention_ord_is_block_ordinal_not_line_index() {
        let idx = test_idx();
        let v = compute_vault_id(Path::new("/tmp/unlinked-ord-test"));
        // Page property line: line index `3`, block ordinal `2`.
        let notes = "type:: Note\n- alpha\n- beta\n- mentions Arch here\n";
        // Continuation line and nested child: line index `4`, block ordinal `2`.
        let multi = "- alpha\n  continued line\n- beta\n  more beta\n  - child mentions Arch\n";
        let arch = "- Architecture page\n";
        for (i, (rel, text)) in [
            ("pages/notes.md", notes),
            ("pages/multi.md", multi),
            ("pages/arch.md", arch),
        ]
        .into_iter()
        .enumerate()
        {
            index_vault_text(
                &idx,
                &v,
                rel,
                true,
                text,
                i64::try_from(i).unwrap_or(0),
                *blake3::hash(text.as_bytes()).as_bytes(),
                TrustRank::RepoUnverified,
            )
            .unwrap_or_else(|e| panic!("index {rel}: {e}"));
        }

        let bl = graph_backlinks(&idx, &v, "arch", true, 50)
            .unwrap_or_else(|e| panic!("backlinks arch: {e}"));
        for (slug, text) in [("notes", notes), ("multi", multi)] {
            let hit = bl
                .hits
                .iter()
                .find(|h| !h.linked && h.src_slug == slug)
                .unwrap_or_else(|| panic!("no unlinked hit from {slug}: {:?}", bl.hits));
            assert_eq!(hit.ord, 2, "{slug}: ord must be a block ordinal: {hit:?}");
            // The ordinal must select the block with the mention in the editor block tree.
            let tree = parse_outliner(&hit.src_rel_path, true, text);
            let block = tree
                .blocks
                .get(hit.ord as usize)
                .unwrap_or_else(|| panic!("{slug}: block {} missing", hit.ord));
            let start = block.content_range.start.0 as usize;
            let end = (block.content_range.end.0 as usize).min(text.len());
            assert!(
                text.get(start..end).unwrap_or("").contains("mentions Arch"),
                "{slug}: block {} does not hold the mention",
                hit.ord
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_configured_vault_dirs_rejects_symlink_config() {
        let root = std::env::temp_dir().join(format!(
            "srx-index-symlink-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        let outside = root.join("real-logseq.toml");
        std::fs::write(
            &outside,
            "[outliner]\npages_directory = \"custom_pages\"\njournals_directory = \"custom_journals\"\n",
        )
        .unwrap_or_else(|e| panic!("write outside cfg: {e}"));
        std::os::unix::fs::symlink(&outside, root.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("symlink cfg: {e}"));

        assert_eq!(
            read_configured_vault_dirs(&root),
            ("pages".to_owned(), "journals".to_owned())
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
