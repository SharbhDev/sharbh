#![forbid(unsafe_code)]

//! Stateful offline-capable mobile outliner store (`zero srx-editor`, zero `unwrap`/`expect`).

use crate::{MobileError, OfflineDraft, SurfaceKind};
use srx_kit::{OutlinerFrameAction, OutlinerFrameRequest, OutlinerFrameResponse};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher, is_safe_vault_rel_path};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum distinct pages held in the mobile outliner cache.
pub const MAX_MOBILE_OUTLINER_PAGES: usize = 64;
/// Maximum blocks stored per cached mobile outliner page.
pub const MAX_MOBILE_OUTLINER_BLOCKS_PER_PAGE: usize = 256;
/// Maximum accepted query expression byte length.
pub const MAX_MOBILE_OUTLINER_QUERY_BYTES: usize = 4_096;
/// Maximum single block text byte length.
pub const MAX_MOBILE_OUTLINER_BLOCK_BYTES: usize = 4_096;

fn split_sexp_clauses(input: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = Some(idx.saturating_add(1));
                }
                depth = depth.saturating_add(1);
                if depth > 16 {
                    return None;
                }
            }
            ')' => {
                if depth == 0 {
                    return None;
                }
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(s) = start.take()
                {
                    let inner = input.get(s..idx)?.trim();
                    if !inner.is_empty() {
                        out.push(inner.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(out)
}

fn eval_mobile_clause(slug: &str, block: &str, clause: &str, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let trimmed = clause.trim();
    if let Some(rest) = trimmed.strip_prefix("and ") {
        return split_sexp_clauses(rest).is_some_and(|cs| {
            !cs.is_empty()
                && cs
                    .iter()
                    .all(|c| eval_mobile_clause(slug, block, c, depth + 1))
        });
    }
    if let Some(rest) = trimmed.strip_prefix("or ") {
        return split_sexp_clauses(rest).is_some_and(|cs| {
            cs.iter()
                .any(|c| eval_mobile_clause(slug, block, c, depth + 1))
        });
    }
    if let Some(rest) = trimmed.strip_prefix("not ") {
        return split_sexp_clauses(rest).is_some_and(|cs| {
            !cs.is_empty()
                && !cs
                    .iter()
                    .any(|c| eval_mobile_clause(slug, block, c, depth + 1))
        });
    }
    let mut parts = trimmed.split_whitespace();
    let Some(head) = parts.next() else {
        return false;
    };
    let args: Vec<&str> = parts.collect();
    let block_upper = block.to_ascii_uppercase();
    let block_lower = block.to_ascii_lowercase();
    match head {
        "task" | "todo" => {
            let lead_raw = block_upper
                .trim_start_matches('-')
                .trim_start_matches('*')
                .trim_start();
            let norm = |s: &str| {
                if s == "CANCELED" {
                    "CANCELLED".to_owned()
                } else {
                    s.to_owned()
                }
            };
            let lead_kw = lead_raw.split_whitespace().next().unwrap_or("");
            let lead_norm = norm(lead_kw);
            args.iter()
                .any(|kw| lead_norm == norm(&kw.to_ascii_uppercase()))
        }
        "has-property" => args
            .first()
            .is_some_and(|k| block_lower.contains(&format!("{}::", k.to_ascii_lowercase()))),
        "property" | "page-property" => match args.as_slice() {
            [k] => block_lower.contains(&format!("{}::", k.to_ascii_lowercase())),
            [k, rest @ ..] => {
                let prefix = format!("{}::", k.to_ascii_lowercase());
                let want = rest.join(" ").to_ascii_lowercase();
                block_lower.lines().any(|line| {
                    line.trim().strip_prefix(&prefix).is_some_and(|v| {
                        let vt = v.trim();
                        vt == want || vt.contains(&want)
                    })
                })
            }
            [] => false,
        },
        "page-tags" | "page-tag" => args.first().is_some_and(|t| {
            let tag_l = t.trim_start_matches('#').to_ascii_lowercase();
            block_lower.contains(&format!("#{tag_l}"))
                || block_lower.lines().any(|line| {
                    line.trim().strip_prefix("tags::").is_some_and(|v| {
                        v.split(',')
                            .any(|p| p.trim().trim_start_matches('#') == tag_l)
                    })
                })
        }),
        "tag" => args.first().is_some_and(|t| {
            let tag_l = t.trim_start_matches('#').to_ascii_lowercase();
            block_lower.contains(&format!("#{tag_l}"))
                || block_lower.contains(&format!("[[{tag_l}]]"))
        }),
        "page" => args.first().is_some_and(|p| {
            let p_l = p.trim().to_ascii_lowercase();
            slug.eq_ignore_ascii_case(&p_l) || block_lower.contains(&format!("[[{p_l}]]"))
        }),
        "namespace" => args.first().is_some_and(|ns| {
            let ns_l = ns.trim().trim_matches('/').to_ascii_lowercase();
            if ns_l.is_empty() {
                return false;
            }
            let slug_l = slug.to_ascii_lowercase();
            slug_l == ns_l || slug_l.starts_with(&format!("{ns_l}/"))
        }),
        "priority" => args.first().is_some_and(|p| {
            let badge = match p.to_ascii_uppercase().as_str() {
                "A" | "1" => "[#A]",
                "B" | "2" => "[#B]",
                "C" | "3" => "[#C]",
                _ => return false,
            };
            block_upper.contains(badge)
        }),
        _ => block_lower.contains(&trimmed.to_ascii_lowercase()),
    }
}

/// Evaluates a bounded offline Logseq query expression against one mobile outliner block.
pub fn matches_mobile_query(slug: &str, block: &str, query_raw: &str) -> bool {
    let trimmed = query_raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let inner = trimmed
        .strip_prefix("{{query")
        .and_then(|s| s.strip_suffix("}}"))
        .unwrap_or(trimmed)
        .trim();
    if inner.starts_with('(')
        && let Some(clauses) = split_sexp_clauses(inner)
        && !clauses.is_empty()
    {
        return clauses
            .iter()
            .all(|c| eval_mobile_clause(slug, block, c, 0));
    }
    block
        .to_ascii_lowercase()
        .contains(&inner.to_ascii_lowercase())
}

fn scrub_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(c))
        .collect()
}

fn slug_from_rel_path(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file
        .strip_suffix(".md")
        .or_else(|| file.strip_suffix(".org"))
        .unwrap_or(file);
    stem.replace("___", "/").to_ascii_lowercase()
}

fn extract_wikilinks(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(open) = rest.find("[[") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("]]") else {
            break;
        };
        let target = after[..close]
            .split_once("][")
            .map_or(&after[..close], |(t, _)| t)
            .trim()
            .to_ascii_lowercase();
        if !target.is_empty()
            && !target.contains("..")
            && !target.contains('\\')
            && !target.contains("//")
            && !target.starts_with('/')
            && !target.ends_with('/')
            && !target.chars().any(char::is_control)
        {
            out.push(target);
        }
        rest = &after[close + 2..];
    }
    out
}

#[derive(Debug, Clone)]
struct MobileOutlinerPage {
    rel_path: String,
    blocks: Vec<String>,
    links: BTreeSet<String>,
    page_properties: BTreeMap<String, String>,
}

impl MobileOutlinerPage {
    fn new(rel_path: String) -> Self {
        Self {
            rel_path,
            blocks: Vec::new(),
            links: BTreeSet::new(),
            page_properties: BTreeMap::new(),
        }
    }

    fn rebuild_links(&mut self) {
        self.links.clear();
        for block in &self.blocks {
            for target in extract_wikilinks(block) {
                self.links.insert(target);
            }
        }
    }
}

/// Vault outliner settings mirrored on mobile (`zero srx-editor`, zero `unwrap`/`expect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileOutlinerSettings {
    pub preferred_format: String,
    pub preferred_workflow_later: bool,
    pub default_home: Option<String>,
    pub pages_dir: String,
    pub journals_dir: String,
    pub macros: BTreeMap<String, String>,
}

impl Default for MobileOutlinerSettings {
    fn default() -> Self {
        Self {
            preferred_format: "markdown".to_owned(),
            preferred_workflow_later: false,
            default_home: None,
            pages_dir: "pages".to_owned(),
            journals_dir: "journals".to_owned(),
            macros: BTreeMap::new(),
        }
    }
}

fn is_valid_mobile_macro_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > 32
        || !first.is_ascii_alphabetic()
        || !bytes
            .iter()
            .skip(1)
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

fn is_safe_mobile_macro_template(tpl: &str) -> bool {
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

fn mobile_contains_word_ci(haystack: &str, needle_lower: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(pos) = lower[from..].find(needle_lower) {
        let start = from + pos;
        let end = start + needle_lower.len();
        let before_ok = start == 0
            || !lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after_ok = end == lower.len()
            || !lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        from = start + needle_lower.len().max(1);
    }
    false
}

/// Bounded in-memory mobile outliner state backing `MobileRequest::OutlinerFrame` and replay.
pub struct MobileOutlinerStore {
    graph_rev: u64,
    active_slug: Option<String>,
    active_rel_path: Option<String>,
    zoomed_block: Option<usize>,
    pages: BTreeMap<String, MobileOutlinerPage>,
    settings: MobileOutlinerSettings,
    secrets: LinearSecretMatcher,
    history_back: Vec<String>,
    history_forward: Vec<String>,
    recent_pages: Vec<String>,
    collapsed_blocks: BTreeMap<String, BTreeSet<usize>>,
    favorites: Vec<String>,
}

impl Default for MobileOutlinerStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MobileOutlinerStore {
    /// Creates an empty mobile outliner store.
    pub fn new() -> Self {
        Self {
            graph_rev: 0,
            active_slug: None,
            active_rel_path: None,
            zoomed_block: None,
            pages: BTreeMap::new(),
            settings: MobileOutlinerSettings::default(),
            secrets: LinearSecretMatcher::new(),
            history_back: Vec::new(),
            history_forward: Vec::new(),
            recent_pages: Vec::new(),
            collapsed_blocks: BTreeMap::new(),
            favorites: Vec::new(),
        }
    }

    /// Returns the list of favorite page slugs.
    pub fn favorites(&self) -> &[String] {
        &self.favorites
    }

    /// Toggles `slug` in the favorites list (capped at `64`); returns `true` when added.
    pub fn toggle_favorite(&mut self, slug: &str) -> bool {
        let norm = slug.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        if let Some(pos) = self
            .favorites
            .iter()
            .position(|f| f.eq_ignore_ascii_case(&norm))
        {
            self.favorites.remove(pos);
            return false;
        }
        if self.favorites.len() >= 64 {
            return false;
        }
        self.favorites.push(norm);
        true
    }

    /// Marks a block index as collapsed on `slug`; returns `true` if newly inserted.
    pub fn collapse_block(&mut self, slug: &str, idx: usize) -> bool {
        let key = slug.trim().to_ascii_lowercase();
        let Some(page) = self.pages.get(&key) else {
            return false;
        };
        if idx >= page.blocks.len() {
            return false;
        }
        self.collapsed_blocks.entry(key).or_default().insert(idx)
    }

    /// Expands a previously collapsed block index on `slug`; returns `true` if removed.
    pub fn expand_block(&mut self, slug: &str, idx: usize) -> bool {
        let key = slug.trim().to_ascii_lowercase();
        let Some(set) = self.collapsed_blocks.get_mut(&key) else {
            return false;
        };
        let removed = set.remove(&idx);
        if set.is_empty() {
            self.collapsed_blocks.remove(&key);
        }
        removed
    }

    /// Collapses every block on `slug` and returns the number of collapsed blocks.
    pub fn collapse_all(&mut self, slug: &str) -> usize {
        let key = slug.trim().to_ascii_lowercase();
        let Some(page) = self.pages.get(&key) else {
            return 0;
        };
        let count = page.blocks.len();
        if count == 0 {
            self.collapsed_blocks.remove(&key);
            return 0;
        }
        let set: BTreeSet<usize> = (0..count).collect();
        self.collapsed_blocks.insert(key, set);
        count
    }

    /// Expands every collapsed block on `slug`.
    pub fn expand_all(&mut self, slug: &str) {
        let key = slug.trim().to_ascii_lowercase();
        self.collapsed_blocks.remove(&key);
    }

    /// Returns `true` when `idx` on `slug` is currently collapsed.
    pub fn is_block_collapsed(&self, slug: &str, idx: usize) -> bool {
        let key = slug.trim().to_ascii_lowercase();
        self.collapsed_blocks
            .get(&key)
            .is_some_and(|set| set.contains(&idx))
    }

    /// Returns filtered, favorites-first `(slug, rel_path, block_count, is_favorite)` entries.
    pub fn all_pages_catalog(
        &self,
        filter: &str,
        only_favorites: bool,
    ) -> Vec<(String, String, usize, bool)> {
        let needle = filter.trim().to_ascii_lowercase();
        let mut out: Vec<(String, String, usize, bool)> = self
            .pages
            .iter()
            .filter_map(|(slug, page)| {
                let is_fav = self.favorites.iter().any(|f| f.eq_ignore_ascii_case(slug));
                if only_favorites && !is_fav {
                    return None;
                }
                if !needle.is_empty()
                    && !slug.to_ascii_lowercase().contains(&needle)
                    && !page.rel_path.to_ascii_lowercase().contains(&needle)
                {
                    return None;
                }
                Some((
                    slug.clone(),
                    page.rel_path.clone(),
                    page.blocks.len(),
                    is_fav,
                ))
            })
            .collect();
        out.sort_by(|a, b| {
            b.3.cmp(&a.3)
                .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
        });
        out
    }

    /// Returns up to `limit.min(32)` wikilink slug completions matching `prefix`.
    pub fn wikilink_suggestions(&self, prefix: &str, limit: usize) -> Vec<String> {
        let cap = limit.min(32);
        if cap == 0 {
            return Vec::new();
        }
        let needle = prefix.trim().to_ascii_lowercase();
        let mut matches: Vec<String> = self
            .pages
            .keys()
            .filter(|slug| needle.is_empty() || slug.to_ascii_lowercase().contains(&needle))
            .cloned()
            .collect();
        matches.sort_by(|a, b| {
            let a_pre = !needle.is_empty() && a.to_ascii_lowercase().starts_with(&needle);
            let b_pre = !needle.is_empty() && b.to_ascii_lowercase().starts_with(&needle);
            b_pre.cmp(&a_pre).then_with(|| a.cmp(b))
        });
        matches.truncate(cap);
        matches
    }

    /// Returns up to `limit.min(32)` unique `#tag` completions across cached pages and favorites.
    pub fn tag_suggestions(&self, prefix: &str, limit: usize) -> Vec<String> {
        let cap = limit.min(32);
        if cap == 0 {
            return Vec::new();
        }
        let needle = prefix.trim().trim_start_matches('#').to_ascii_lowercase();
        let mut tags: BTreeSet<String> = BTreeSet::new();
        for fav in &self.favorites {
            let clean = fav.trim().trim_start_matches('#').to_ascii_lowercase();
            if !clean.is_empty() {
                tags.insert(clean);
            }
        }
        for page in self.pages.values() {
            for block in &page.blocks {
                let bytes = block.as_bytes();
                for (idx, ch) in block.char_indices() {
                    if ch != '#' {
                        continue;
                    }
                    let prev_ok = idx == 0
                        || block[..idx]
                            .chars()
                            .next_back()
                            .is_some_and(char::is_whitespace);
                    if !prev_ok {
                        continue;
                    }
                    let rest = &block[idx + 1..];
                    let tag_len = rest
                        .bytes()
                        .take_while(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/')
                        })
                        .count();
                    let _ = bytes;
                    if tag_len > 0 {
                        tags.insert(rest[..tag_len].to_ascii_lowercase());
                    }
                }
            }
        }
        let mut matches: Vec<String> = tags
            .into_iter()
            .filter(|t| needle.is_empty() || t.contains(&needle))
            .collect();
        matches.sort_by(|a, b| {
            let a_pre = !needle.is_empty() && a.starts_with(&needle);
            let b_pre = !needle.is_empty() && b.starts_with(&needle);
            b_pre.cmp(&a_pre).then_with(|| a.cmp(b))
        });
        matches.truncate(cap);
        matches
    }

    /// Returns up to `limit.min(32)` `(uuid, slug, preview)` block-ref completions.
    pub fn block_ref_suggestions(
        &self,
        query: &str,
        limit: usize,
    ) -> Vec<(String, String, String)> {
        let cap = limit.min(32);
        if cap == 0 {
            return Vec::new();
        }
        let needle = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for (slug, page) in &self.pages {
            for block in &page.blocks {
                let mut uuid: Option<String> = None;
                let mut preview_raw = "";
                for line in block.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("id::") {
                        let cand = rest.trim();
                        if !cand.is_empty() {
                            uuid = Some(cand.to_owned());
                        }
                    } else if let Some((_, rest)) = trimmed.split_once("id::") {
                        let cand = rest.split_whitespace().next().unwrap_or("");
                        if !cand.is_empty() {
                            uuid = Some(cand.to_owned());
                        }
                        if preview_raw.is_empty() {
                            preview_raw = trimmed;
                        }
                    } else if preview_raw.is_empty() && !trimmed.is_empty() {
                        preview_raw = trimmed.trim_start_matches(['-', '*', ' ']);
                    }
                }
                let Some(id) = uuid else {
                    continue;
                };
                let is_secret = matches!(
                    self.secrets.scan(preview_raw.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                );
                let preview = if is_secret {
                    "[redacted secret]".to_owned()
                } else {
                    preview_raw.chars().take(64).collect()
                };
                let matched = needle.is_empty()
                    || id.to_ascii_lowercase().contains(&needle)
                    || (!is_secret && preview.to_ascii_lowercase().contains(&needle));
                if matched {
                    out.push((id, slug.clone(), preview));
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Returns up to `limit.min(32)` cached journal `(slug, rel_path, block_count)` entries descending.
    pub fn journals_stream(&self, limit: usize) -> Vec<(String, String, usize)> {
        let cap = limit.min(32);
        if cap == 0 {
            return Vec::new();
        }
        let configured = format!("{}/", self.settings.journals_dir.trim_matches('/'));
        let mut out: Vec<(String, String, usize)> = self
            .pages
            .iter()
            .filter_map(|(slug, page)| {
                let is_journal = page.rel_path.starts_with("journals/")
                    || (configured != "/" && page.rel_path.starts_with(&configured));
                is_journal.then(|| (slug.clone(), page.rel_path.clone(), page.blocks.len()))
            })
            .collect();
        out.sort_by(|a, b| b.1.cmp(&a.1));
        out.truncate(cap);
        out
    }

    /// Returns up to `64` `(src_slug, rel_path, block_idx, linked, snippet)` backlinks for `slug`.
    pub fn backlinks_for(
        &self,
        slug: &str,
        include_unlinked: bool,
    ) -> Vec<(String, String, usize, bool, String)> {
        let target = slug.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (src_slug, page) in &self.pages {
            if src_slug.eq_ignore_ascii_case(&target) {
                continue;
            }
            for (idx, block) in page.blocks.iter().enumerate() {
                let is_linked = extract_wikilinks(block)
                    .into_iter()
                    .any(|w| w.eq_ignore_ascii_case(&target));
                let is_secret = matches!(
                    self.secrets.scan(block.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                );
                let is_unlinked = !is_linked
                    && include_unlinked
                    && target.len() >= 2
                    && !is_secret
                    && mobile_contains_word_ci(block, &target);
                if !is_linked && !is_unlinked {
                    continue;
                }
                let snippet = if is_secret {
                    "[redacted secret]".to_owned()
                } else {
                    block.trim().chars().take(80).collect()
                };
                out.push((
                    src_slug.clone(),
                    page.rel_path.clone(),
                    idx,
                    is_linked,
                    snippet,
                ));
                if out.len() >= 64 {
                    return out;
                }
            }
        }
        out
    }

    /// Wraps `[start..end]` inside a cached block with inline markup delimiters.
    pub fn wrap_block_inline_markup(
        &mut self,
        slug: &str,
        block_idx: usize,
        start: usize,
        end: usize,
        prefix: &str,
        suffix: &str,
    ) -> Result<String, MobileError> {
        if prefix.contains('\n')
            || prefix.contains('\r')
            || suffix.contains('\n')
            || suffix.contains('\r')
            || prefix.chars().any(srx_proto::is_invisible_or_control)
            || suffix.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(MobileError::Codec("invalid markup delimiters".to_owned()));
        }
        let key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get_mut(&key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let Some(block) = page.blocks.get(block_idx) else {
            return Err(MobileError::Codec("block index out of range".to_owned()));
        };
        if start > end
            || end > block.len()
            || !block.is_char_boundary(start)
            || !block.is_char_boundary(end)
        {
            return Err(MobileError::Codec("invalid markup byte range".to_owned()));
        }
        let mut updated = String::with_capacity(block.len() + prefix.len() + suffix.len());
        updated.push_str(&block[..start]);
        updated.push_str(prefix);
        updated.push_str(&block[start..end]);
        updated.push_str(suffix);
        updated.push_str(&block[end..]);
        if updated.len() > 4096 {
            return Err(MobileError::Codec("block exceeds 4096 bytes".to_owned()));
        }
        if matches!(
            self.secrets.scan(updated.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::Codec(
                "secret detected in block text".to_owned(),
            ));
        }
        page.blocks[block_idx] = updated.clone();
        page.rebuild_links();
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(updated)
    }

    /// Records a page visit in bounded back/forward history (`<= 64`) and MRU recent list (`<= 16`).
    pub fn record_visit(&mut self, slug: &str) {
        let norm = slug.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        if let Some(cur) = self.active_slug.clone()
            && !cur.is_empty()
            && !cur.eq_ignore_ascii_case(&norm)
        {
            self.history_back.push(cur);
            if self.history_back.len() > 64 {
                self.history_back.remove(0);
            }
            self.history_forward.clear();
        }
        self.recent_pages.retain(|p| !p.eq_ignore_ascii_case(&norm));
        self.recent_pages.insert(0, norm);
        self.recent_pages.truncate(16);
    }

    /// Pops the previous page from `history_back`, pushing the current page onto `history_forward`.
    pub fn go_back(&mut self) -> Option<String> {
        let prev = self.history_back.pop()?;
        if let Some(cur) = self.active_slug.clone()
            && !cur.is_empty()
        {
            self.history_forward.push(cur);
            if self.history_forward.len() > 64 {
                self.history_forward.remove(0);
            }
        }
        if let Some(page) = self.pages.get(&prev) {
            self.active_rel_path = Some(page.rel_path.clone());
        }
        self.active_slug = Some(prev.clone());
        self.zoomed_block = None;
        self.recent_pages.retain(|p| !p.eq_ignore_ascii_case(&prev));
        self.recent_pages.insert(0, prev.clone());
        self.recent_pages.truncate(16);
        Some(prev)
    }

    /// Pops the next page from `history_forward`, pushing the current page onto `history_back`.
    pub fn go_forward(&mut self) -> Option<String> {
        let next = self.history_forward.pop()?;
        if let Some(cur) = self.active_slug.clone()
            && !cur.is_empty()
        {
            self.history_back.push(cur);
            if self.history_back.len() > 64 {
                self.history_back.remove(0);
            }
        }
        if let Some(page) = self.pages.get(&next) {
            self.active_rel_path = Some(page.rel_path.clone());
        }
        self.active_slug = Some(next.clone());
        self.zoomed_block = None;
        self.recent_pages.retain(|p| !p.eq_ignore_ascii_case(&next));
        self.recent_pages.insert(0, next.clone());
        self.recent_pages.truncate(16);
        Some(next)
    }

    /// Returns MRU visited page slugs (`<= 16`).
    pub fn recent_pages(&self) -> &[String] {
        &self.recent_pages
    }

    /// Returns matching Logseq slash commands for `prefix` (zero heap alloc for static labels).
    pub fn matching_mobile_slash_commands(prefix: &str) -> Vec<(&'static str, &'static str)> {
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
            ("embed", "Embed block or page"),
            ("query", "Query block"),
            ("draw", "Whiteboard link"),
        ];
        let needle = prefix.trim().trim_start_matches('/').to_ascii_lowercase();
        CMDS.iter()
            .copied()
            .filter(|(cmd, desc)| {
                needle.is_empty()
                    || cmd.contains(&needle)
                    || desc.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns the active zoomed block index, if any.
    pub fn zoomed_block(&self) -> Option<usize> {
        self.zoomed_block
    }

    /// Sets or clears subtree zoom on the active page.
    pub fn zoom_block(&mut self, idx: Option<usize>) -> Result<(), MobileError> {
        let Some(z) = idx else {
            self.zoomed_block = None;
            return Ok(());
        };
        let active = self
            .active_slug
            .as_deref()
            .and_then(|s| self.pages.get(s))
            .ok_or_else(|| MobileError::Codec("no active outliner page".to_owned()))?;
        if z >= active.blocks.len() {
            return Err(MobileError::Codec("block index out of range".to_owned()));
        }
        self.zoomed_block = Some(z);
        Ok(())
    }

    /// Inserts a validated child or sibling block inside a cached page (`zero srx-editor`).
    pub fn insert_block(
        &mut self,
        slug: &str,
        block_idx: usize,
        as_child: bool,
        body: &str,
    ) -> Result<usize, MobileError> {
        let trimmed = body.trim();
        if trimmed.is_empty()
            || trimmed.len() > 4096
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(MobileError::Codec("invalid block text".to_owned()));
        }
        if matches!(
            self.secrets.scan(trimmed.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::Codec(
                "secret detected in block text".to_owned(),
            ));
        }
        let page_key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get_mut(&page_key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        if page.blocks.len() >= MAX_MOBILE_OUTLINER_BLOCKS_PER_PAGE {
            return Err(MobileError::Codec(
                "mobile outliner block cap reached".to_owned(),
            ));
        }
        let Some(root_line) = page.blocks.get(block_idx) else {
            return Err(MobileError::Codec("block index out of range".to_owned()));
        };
        let is_org = page.rel_path.ends_with(".org");
        let line_depth = |s: &str| {
            if is_org {
                s.bytes().take_while(|&b| b == b'*').count()
            } else {
                s.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
            }
        };
        let root_depth = line_depth(root_line);
        let mut insert_at = block_idx.saturating_add(1);
        while let Some(later) = page.blocks.get(insert_at) {
            if line_depth(later) > root_depth {
                insert_at = insert_at.saturating_add(1);
            } else {
                break;
            }
        }
        let formatted = if is_org {
            let stars = root_depth
                .max(1)
                .saturating_add(usize::from(as_child))
                .min(16);
            format!("{} {trimmed}", "*".repeat(stars))
        } else {
            let indent = " ".repeat(root_depth.saturating_add(if as_child { 2 } else { 0 }));
            format!("{indent}- {trimmed}")
        };
        page.blocks.insert(insert_at, formatted);
        page.rebuild_links();
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(insert_at)
    }

    /// Exports a cached page or active zoomed subtree cleanly, blocking secrets fail-closed.
    pub fn export_page_clean(&self, slug: &str, plain_text: bool) -> Result<String, MobileError> {
        let page_key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get(&page_key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let is_org = page.rel_path.ends_with(".org");
        let line_depth = |s: &str| {
            if is_org {
                s.bytes().take_while(|&b| b == b'*').count()
            } else {
                s.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
            }
        };
        let zoom_opt = if self.active_slug.as_deref() == Some(page_key.as_str()) {
            self.zoomed_block
        } else {
            None
        };
        let (start_idx, end_idx, base_depth) = if let Some(z) = zoom_opt {
            let Some(root_line) = page.blocks.get(z) else {
                return Err(MobileError::Codec("block index out of range".to_owned()));
            };
            let rd = line_depth(root_line);
            let mut end = z.saturating_add(1);
            while let Some(later) = page.blocks.get(end) {
                if line_depth(later) > rd {
                    end = end.saturating_add(1);
                } else {
                    break;
                }
            }
            (z, end, rd)
        } else {
            (0, page.blocks.len(), 0)
        };
        let slice = page.blocks.get(start_idx..end_idx).unwrap_or(&[]);
        for line in slice {
            if matches!(
                self.secrets.scan(line.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                return Err(MobileError::Codec(
                    "secret detected in note; export blocked".to_owned(),
                ));
            }
        }
        let mut out = String::new();
        let mut in_drawer = false;
        for line in slice {
            let trimmed = line.trim();
            let upper = trimmed.to_ascii_uppercase();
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
                && matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "id" | "collapsed" | "template" | "template-including-parent" | "heading"
                )
            {
                continue;
            }
            let rel_depth = line_depth(line).saturating_sub(base_depth);
            let body = if is_org {
                let stars = line.bytes().take_while(|&b| b == b'*').count();
                line.get(stars..).unwrap_or("").trim_start()
            } else {
                trimmed.strip_prefix("- ").unwrap_or(trimmed)
            };
            let clean = if plain_text {
                body.replace("**", "")
                    .replace("__", "")
                    .replace("==", "")
                    .replace("~~", "")
                    .replace("[[", "")
                    .replace("]]", "")
            } else {
                body.to_owned()
            };
            out.push_str(&format!("{}- {clean}\n", " ".repeat(rel_depth)));
        }
        Ok(out)
    }

    /// Resolves `((uuid))`, `{{embed ((uuid))}}`, and `{{embed [[Page]]}}` transclusions
    /// across cached mobile pages (`zero srx-editor`, `zero unsafe`, zero `unwrap`/`expect`).
    pub fn resolve_transclusions(
        &self,
        slug: &str,
        max_depth: u8,
    ) -> Result<BTreeMap<String, String>, MobileError> {
        let target_slug = slug.trim().to_ascii_lowercase();
        let Some((page_key, page)) = self.find_mobile_page_or_alias(&target_slug) else {
            return Err(MobileError::Codec("outliner page not found".to_owned()));
        };
        let depth_limit = max_depth.clamp(1, 4);
        let mut results = BTreeMap::new();
        for line in &page.blocks {
            if results.len() >= 64 {
                break;
            }
            for token in extract_mobile_transclusion_tokens(line) {
                if results.len() >= 64 {
                    break;
                }
                if let std::collections::btree_map::Entry::Vacant(e) =
                    results.entry(token.key.clone())
                {
                    let mut visited = BTreeSet::new();
                    visited.insert(format!("p:{page_key}"));
                    if let Some(text) = self.resolve_mobile_token(&token, depth_limit, &mut visited)
                    {
                        e.insert(text);
                    }
                }
            }
        }
        Ok(results)
    }

    /// Runs a structured query and projects matching blocks into a sortable table
    /// (`zero srx-editor`, `zero unsafe`, zero `unwrap`/`expect`).
    pub fn query_table(
        &self,
        query_raw: &str,
        sort_by: Option<&str>,
        sort_desc: bool,
        columns: Option<&[&str]>,
    ) -> Result<MobileQueryTable, MobileError> {
        let trimmed = query_raw.trim();
        if trimmed.len() > 1024
            || trimmed.contains(":view")
            || trimmed.contains("(fn ")
            || trimmed.contains("(fn[")
        {
            return Err(MobileError::Codec(
                "unsupported or oversized mobile query".to_owned(),
            ));
        }
        let norm_cols: Vec<String> = match columns {
            Some(list) if !list.is_empty() => {
                let mut out = Vec::new();
                for raw in list {
                    if out.len() >= 8 {
                        break;
                    }
                    let c = raw.trim().trim_start_matches(':').to_ascii_lowercase();
                    if matches!(c.as_str(), "page" | "task" | "priority" | "block")
                        && !out.contains(&c)
                    {
                        out.push(c);
                    }
                }
                if out.is_empty() {
                    vec![
                        "page".to_owned(),
                        "task".to_owned(),
                        "priority".to_owned(),
                        "block".to_owned(),
                    ]
                } else {
                    out
                }
            }
            _ => vec![
                "page".to_owned(),
                "task".to_owned(),
                "priority".to_owned(),
                "block".to_owned(),
            ],
        };
        let mut rows = Vec::new();
        for (slug, page) in &self.pages {
            for line in &page.blocks {
                if rows.len() >= 100 {
                    break;
                }
                if !matches_mobile_query(slug, line, trimmed) {
                    continue;
                }
                let body = line.trim().strip_prefix("- ").unwrap_or(line.trim());
                let redacted = if matches!(
                    self.secrets.scan(body.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) {
                    "[Secret content redacted]".to_owned()
                } else {
                    body.to_owned()
                };
                let task = extract_mobile_task_marker(body).to_owned();
                let priority = extract_mobile_priority(body).to_owned();
                rows.push(MobileQueryTableRow {
                    page: slug.clone(),
                    task,
                    priority,
                    block: redacted,
                });
            }
        }
        if let Some(col_raw) = sort_by {
            let col = col_raw.trim().trim_start_matches(':').to_ascii_lowercase();
            let prio_rank = |p: &str| match p {
                "[#A]" => 1u8,
                "[#B]" => 2,
                "[#C]" => 3,
                _ => u8::MAX,
            };
            rows.sort_by(|a, b| {
                let ord = match col.as_str() {
                    "page" => a.page.cmp(&b.page),
                    "task" => a.task.cmp(&b.task),
                    "priority" => prio_rank(&a.priority).cmp(&prio_rank(&b.priority)),
                    "block" => a
                        .block
                        .to_ascii_lowercase()
                        .cmp(&b.block.to_ascii_lowercase()),
                    _ => std::cmp::Ordering::Equal,
                };
                let directed = if sort_desc { ord.reverse() } else { ord };
                directed.then_with(|| a.page.cmp(&b.page).then_with(|| a.block.cmp(&b.block)))
            });
        }
        Ok(MobileQueryTable {
            columns: norm_cols,
            rows,
        })
    }

    /// Resolves a page slug or declared alias to its canonical cached slug.
    pub fn resolve_alias_slug(&self, slug_or_alias: &str) -> Option<String> {
        self.find_mobile_page_or_alias(slug_or_alias)
            .map(|(slug, _)| slug)
    }

    /// Finds unlinked plain-word mentions of aliases declared on `canonical_slug`.
    ///
    /// Skips `[[...]]`, inline code spans, property lines (`::`), and secret pages fail-closed.
    pub fn find_unlinked_alias_mentions(
        &self,
        canonical_slug: &str,
    ) -> Vec<(String, usize, String, String)> {
        let canon = canonical_slug.trim().to_ascii_lowercase();
        let Some(canon_page) = self.pages.get(&canon) else {
            return Vec::new();
        };
        let mut aliases: Vec<String> = Vec::new();
        for key in ["alias", "aliases"] {
            if let Some(val) = canon_page.page_properties.get(key) {
                for raw in val.split(',') {
                    let a = raw.trim();
                    if !a.is_empty()
                        && !aliases
                            .iter()
                            .any(|existing| existing.eq_ignore_ascii_case(a))
                    {
                        aliases.push(a.to_owned());
                    }
                }
            }
        }
        if aliases.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for (src_slug, page) in &self.pages {
            if hits.len() >= 64 {
                break;
            }
            if src_slug == &canon || self.mobile_page_has_secret(page) {
                continue;
            }
            for (idx, line) in page.blocks.iter().enumerate() {
                if hits.len() >= 64 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.contains("::") {
                    continue;
                }
                for alias in &aliases {
                    if hits.len() >= 64 {
                        break;
                    }
                    if has_unlinked_plain_mention(trimmed, alias) {
                        hits.push((
                            src_slug.clone(),
                            idx,
                            alias.clone(),
                            truncate_mobile_preview(trimmed, 160),
                        ));
                    }
                }
            }
        }
        hits
    }

    /// Returns the immediate parent namespace slug, or `None` for root-level slugs.
    pub fn parent_namespace_slug(&self, slug: &str) -> Option<String> {
        let norm = normalize_mobile_namespace_slug(slug)?;
        norm.rsplit_once('/').map(|(parent, _)| parent.to_owned())
    }

    /// Returns cumulative namespace breadcrumbs for `slug`.
    pub fn namespace_breadcrumbs(&self, slug: &str) -> Vec<MobileNamespaceCrumb> {
        let Some(norm) = normalize_mobile_namespace_slug(slug) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut acc = String::new();
        for seg in norm.split('/').take(16) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            out.push(MobileNamespaceCrumb {
                label: seg.to_owned(),
                full_slug: acc.clone(),
            });
        }
        out
    }

    /// Lists sorted non-journal descendant namespace pages matching `prefix` (empty lists all).
    pub fn namespace_children(&self, prefix: &str) -> Vec<MobileNamespaceChild> {
        let raw_prefix = prefix.trim();
        let match_prefix = if raw_prefix.is_empty() {
            None
        } else {
            let Some(norm) = normalize_mobile_namespace_slug(raw_prefix) else {
                return Vec::new();
            };
            Some(format!("{norm}/"))
        };
        let mut out: BTreeMap<String, MobileNamespaceChild> = BTreeMap::new();
        for page in self.pages.values() {
            if out.len() >= 512 {
                break;
            }
            if page.rel_path.starts_with("journals/") {
                continue;
            }
            let slug = slug_from_rel_path(&page.rel_path);
            let Some(norm) = normalize_mobile_namespace_slug(&slug) else {
                continue;
            };
            let depth = match &match_prefix {
                Some(mp) => {
                    let Some(tail) = norm.strip_prefix(mp.as_str()) else {
                        continue;
                    };
                    if tail.is_empty() {
                        continue;
                    }
                    tail.matches('/').count()
                }
                None => norm.matches('/').count(),
            };
            let leaf = norm.rsplit('/').next().unwrap_or(&norm).to_owned();
            out.entry(norm.clone())
                .or_insert_with(|| MobileNamespaceChild {
                    slug: norm,
                    rel_path: page.rel_path.clone(),
                    leaf,
                    depth,
                    direct_child: depth == 0,
                });
        }
        out.into_values().collect()
    }

    /// Switches `active_slug` to the immediate parent namespace if present or aliased.
    pub fn open_namespace_parent(&mut self) -> Option<String> {
        let current = self.active_slug.as_deref()?;
        let parent = self.parent_namespace_slug(current)?;
        let resolved = self.resolve_alias_slug(&parent)?;
        self.record_visit(&resolved);
        self.active_slug = Some(resolved.clone());
        self.zoomed_block = None;
        self.graph_rev = self.graph_rev.saturating_add(1);
        Some(resolved)
    }

    fn find_mobile_page_or_alias(&self, query: &str) -> Option<(String, &MobileOutlinerPage)> {
        let lower = query.trim().to_ascii_lowercase();
        if let Some(p) = self.pages.get(&lower) {
            return Some((lower, p));
        }
        for (slug, page) in &self.pages {
            for prop_key in ["alias", "aliases"] {
                if let Some(val) = page.page_properties.get(prop_key)
                    && val
                        .split(',')
                        .any(|a| a.trim().eq_ignore_ascii_case(&lower))
                {
                    return Some((slug.clone(), page));
                }
            }
        }
        None
    }

    fn find_mobile_block_by_uuid(
        &self,
        uuid: &str,
    ) -> Option<(String, usize, &MobileOutlinerPage)> {
        let needle = uuid.trim();
        if needle.is_empty() {
            return None;
        }
        for (slug, page) in &self.pages {
            for (idx, line) in page.blocks.iter().enumerate() {
                if let Some((k, v)) = line.trim().split_once("::")
                    && k.trim().eq_ignore_ascii_case("id")
                    && v.trim() == needle
                {
                    let block_idx = idx.saturating_sub(1);
                    return Some((slug.clone(), block_idx, page));
                }
            }
        }
        None
    }

    fn mobile_page_has_secret(&self, page: &MobileOutlinerPage) -> bool {
        page.blocks.iter().any(|l| {
            matches!(
                self.secrets.scan(l.as_bytes()),
                ScrubStatus::SecretFound { .. }
            )
        })
    }

    fn resolve_mobile_token(
        &self,
        token: &MobileTransclusionToken,
        remaining_depth: u8,
        visited: &mut BTreeSet<String>,
    ) -> Option<String> {
        const REDACTED: &str = "[Secret content redacted]";
        const CYCLE: &str = "[Cycle or depth limit reached]";
        match token.kind {
            MobileTransclusionKind::BlockRef | MobileTransclusionKind::EmbedBlock => {
                let (slug, start_idx, page) = self.find_mobile_block_by_uuid(&token.target)?;
                if self.mobile_page_has_secret(page) {
                    return Some(REDACTED.to_owned());
                }
                let visit_key = format!("b:{}", token.target.trim());
                if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
                    return Some(CYCLE.to_owned());
                }
                let include_children = matches!(token.kind, MobileTransclusionKind::EmbedBlock);
                let is_org = page.rel_path.ends_with(".org");
                let line_depth = |s: &str| {
                    if is_org {
                        s.bytes().take_while(|&b| b == b'*').count()
                    } else {
                        s.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
                    }
                };
                let base_depth = page
                    .blocks
                    .get(start_idx)
                    .map(|l| line_depth(l))
                    .unwrap_or(0);
                let mut parts = Vec::new();
                for (offset, line) in page.blocks.iter().skip(start_idx).enumerate() {
                    if parts.len() >= 8 {
                        break;
                    }
                    let d = line_depth(line);
                    if offset > 0 && !include_children && line.trim_start().starts_with("- ") {
                        break;
                    }
                    if offset > 0
                        && include_children
                        && line.trim_start().starts_with("- ")
                        && d <= base_depth
                    {
                        break;
                    }
                    let trimmed = line.trim();
                    if let Some((k, _)) = trimmed.split_once("::")
                        && matches!(
                            k.trim().to_ascii_lowercase().as_str(),
                            "id" | "collapsed"
                                | "template"
                                | "template-including-parent"
                                | "heading"
                        )
                    {
                        continue;
                    }
                    let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
                    let mut expanded = body.to_owned();
                    for inner in extract_mobile_transclusion_tokens(body) {
                        if let Some(sub) =
                            self.resolve_mobile_token(&inner, remaining_depth - 1, visited)
                        {
                            expanded = expanded.replace(&inner.raw, &sub);
                        }
                    }
                    if !expanded.trim().is_empty() {
                        parts.push(expanded.trim().to_owned());
                    }
                }
                visited.remove(&visit_key);
                let _ = slug;
                let joined = if include_children {
                    parts.join("\n")
                } else {
                    parts.join(" ")
                };
                Some(truncate_mobile_preview(&joined, 512))
            }
            MobileTransclusionKind::EmbedPage => {
                let (slug, page) = self.find_mobile_page_or_alias(&token.target)?;
                if self.mobile_page_has_secret(page) {
                    return Some(REDACTED.to_owned());
                }
                let visit_key = format!("p:{slug}");
                if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
                    return Some(CYCLE.to_owned());
                }
                let mut parts = Vec::new();
                for line in &page.blocks {
                    if parts.len() >= 8 {
                        break;
                    }
                    let trimmed = line.trim();
                    if let Some((k, _)) = trimmed.split_once("::")
                        && matches!(
                            k.trim().to_ascii_lowercase().as_str(),
                            "id" | "collapsed"
                                | "template"
                                | "template-including-parent"
                                | "heading"
                        )
                    {
                        continue;
                    }
                    let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
                    let mut expanded = body.to_owned();
                    for inner in extract_mobile_transclusion_tokens(body) {
                        if let Some(sub) =
                            self.resolve_mobile_token(&inner, remaining_depth - 1, visited)
                        {
                            expanded = expanded.replace(&inner.raw, &sub);
                        }
                    }
                    if !expanded.trim().is_empty() {
                        parts.push(expanded.trim().to_owned());
                    }
                }
                visited.remove(&visit_key);
                Some(truncate_mobile_preview(&parts.join("\n"), 512))
            }
        }
    }

    /// Returns the current mobile outliner settings.
    pub fn settings(&self) -> &MobileOutlinerSettings {
        &self.settings
    }

    /// Validates and adds, updates, or removes a declarative macro on mobile (`zero srx-editor`).
    pub fn upsert_macro(
        &mut self,
        name: &str,
        template: Option<&str>,
    ) -> Result<&MobileOutlinerSettings, MobileError> {
        let trimmed_name = name.trim();
        if !is_valid_mobile_macro_name(trimmed_name) {
            return Err(MobileError::Codec(
                "invalid or reserved macro name".to_owned(),
            ));
        }
        let lower = trimmed_name.to_ascii_lowercase();
        match template.map(str::trim).filter(|s| !s.is_empty()) {
            None => {
                self.settings.macros.remove(&lower);
            }
            Some(tpl) => {
                if !is_safe_mobile_macro_template(tpl) {
                    return Err(MobileError::Codec("unsafe macro template".to_owned()));
                }
                if matches!(
                    self.secrets.scan(tpl.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) {
                    return Err(MobileError::Codec(
                        "secret detected in macro template".to_owned(),
                    ));
                }
                if !self.settings.macros.contains_key(&lower) && self.settings.macros.len() >= 64 {
                    return Err(MobileError::Codec("macros limit (64) reached".to_owned()));
                }
                self.settings.macros.insert(lower, tpl.to_owned());
            }
        }
        Ok(&self.settings)
    }

    /// Expands a declarative macro once with `$1..$9` substitution (non-recursive, `<= 512` bytes).
    pub fn expand_macro(&self, name: &str, args: &[&str]) -> Option<String> {
        let lower = name.trim().to_ascii_lowercase();
        let tpl = self
            .settings
            .macros
            .get(name)
            .or_else(|| self.settings.macros.get(&lower))?;
        if !is_safe_mobile_macro_template(tpl) {
            return None;
        }
        let mut out = String::new();
        let bytes = tpl.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && out.len() < 512 {
            if bytes.get(i) == Some(&b'$')
                && let Some(&d) = bytes.get(i.saturating_add(1))
                && d.is_ascii_digit()
                && d != b'0'
            {
                let idx = usize::from(d - b'1');
                if let Some(arg) = args.get(idx) {
                    for ch in arg.chars() {
                        if srx_proto::is_invisible_or_control(ch) {
                            continue;
                        }
                        if out.len().saturating_add(ch.len_utf8()) > 512 {
                            break;
                        }
                        out.push(ch);
                    }
                }
                i = i.saturating_add(2);
                continue;
            }
            let Some(ch) = tpl.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if out.len().saturating_add(ch.len_utf8()) > 512 {
                break;
            }
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        }
        Some(out)
    }

    /// Validates and updates mobile outliner settings (blocks secrets and invalid segments).
    pub fn update_settings(
        &mut self,
        preferred_format: Option<&str>,
        preferred_workflow: Option<&str>,
        default_home: Option<Option<&str>>,
        pages_dir: Option<&str>,
        journals_dir: Option<&str>,
    ) -> Result<&MobileOutlinerSettings, MobileError> {
        let mut next = self.settings.clone();
        if let Some(fmt) = preferred_format {
            if fmt.chars().any(srx_proto::is_invisible_or_control) {
                return Err(MobileError::Codec(
                    "preferred_format contains forbidden characters".to_owned(),
                ));
            }
            let lower = fmt.trim().to_ascii_lowercase();
            if !matches!(lower.as_str(), "markdown" | "org") {
                return Err(MobileError::Codec(
                    "preferred_format must be 'markdown' or 'org'".to_owned(),
                ));
            }
            next.preferred_format = lower;
        }
        if let Some(wf) = preferred_workflow {
            if wf.chars().any(srx_proto::is_invisible_or_control) {
                return Err(MobileError::Codec(
                    "preferred_workflow contains forbidden characters".to_owned(),
                ));
            }
            let lower = wf.trim().to_ascii_lowercase();
            next.preferred_workflow_later = match lower.as_str() {
                "todo" => false,
                "now" | "later" => true,
                _ => {
                    return Err(MobileError::Codec(
                        "preferred_workflow must be 'todo', 'now', or 'later'".to_owned(),
                    ));
                }
            };
        }
        if let Some(home_opt) = default_home {
            match home_opt {
                None => next.default_home = None,
                Some(raw) => {
                    if raw.chars().any(srx_proto::is_invisible_or_control) {
                        return Err(MobileError::Codec("invalid default_home".to_owned()));
                    }
                    let t = raw.trim();
                    if t.is_empty()
                        || t.chars().count() > 128
                        || t.starts_with('-')
                        || t.contains("..")
                        || t.contains('\\')
                        || t.starts_with('/')
                        || t.ends_with('/')
                        || t.contains('"')
                        || t.contains('#')
                        || t.contains("[[")
                        || t.contains("]]")
                        || t.contains("][")
                        || t.contains('`')
                    {
                        return Err(MobileError::Codec("invalid default_home".to_owned()));
                    }
                    if matches!(
                        self.secrets.scan(t.as_bytes()),
                        ScrubStatus::SecretFound { .. }
                    ) {
                        return Err(MobileError::Codec(
                            "secret detected in default_home".to_owned(),
                        ));
                    }
                    next.default_home = Some(t.to_owned());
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
                && !is_windows_reserved_dir_name(raw)
        };
        if let Some(pd) = pages_dir {
            if pd.chars().any(srx_proto::is_invisible_or_control) {
                return Err(MobileError::Codec("invalid pages_dir segment".to_owned()));
            }
            let t = pd.trim();
            if !is_valid_dir(t) {
                return Err(MobileError::Codec("invalid pages_dir segment".to_owned()));
            }
            next.pages_dir = t.to_owned();
        }
        if let Some(jd) = journals_dir {
            if jd.chars().any(srx_proto::is_invisible_or_control) {
                return Err(MobileError::Codec(
                    "invalid journals_dir segment".to_owned(),
                ));
            }
            let t = jd.trim();
            if !is_valid_dir(t) {
                return Err(MobileError::Codec(
                    "invalid journals_dir segment".to_owned(),
                ));
            }
            next.journals_dir = t.to_owned();
        }
        if next.pages_dir.eq_ignore_ascii_case(&next.journals_dir) {
            return Err(MobileError::Codec(
                "pages_dir and journals_dir must differ".to_owned(),
            ));
        }
        self.settings = next;
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(&self.settings)
    }

    /// Returns the number of cached pages.
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Returns the current graph revision counter.
    pub fn graph_rev(&self) -> u64 {
        self.graph_rev
    }

    /// Returns the blocks stored for `slug`, if present.
    pub fn page_blocks(&self, slug: &str) -> Option<&[String]> {
        self.pages
            .get(&slug.to_ascii_lowercase())
            .map(|p| p.blocks.as_slice())
    }

    fn ensure_page(&mut self, rel_path: &str) -> Result<String, MobileError> {
        if !is_safe_vault_rel_path(rel_path) {
            return Err(MobileError::Codec(format!(
                "unsafe outliner target path: {rel_path}"
            )));
        }
        let slug = slug_from_rel_path(rel_path);
        if !self.pages.contains_key(&slug) {
            if self.pages.len() >= MAX_MOBILE_OUTLINER_PAGES {
                return Err(MobileError::Codec(
                    "mobile outliner page cap reached".to_owned(),
                ));
            }
            self.pages
                .insert(slug.clone(), MobileOutlinerPage::new(rel_path.to_owned()));
        }
        Ok(slug)
    }

    fn count_backlinks(&self, target_slug: &str, include_unlinked: bool) -> (u32, Vec<String>) {
        let mut sources = Vec::new();
        for (src_slug, page) in &self.pages {
            if src_slug == target_slug {
                continue;
            }
            let linked = page.links.contains(target_slug);
            let unlinked = include_unlinked
                && !linked
                && page
                    .blocks
                    .iter()
                    .any(|b| b.to_ascii_lowercase().contains(target_slug));
            if linked || unlinked {
                sources.push(src_slug.clone());
            }
        }
        let count = u32::try_from(sources.len()).unwrap_or(u32::MAX);
        (count, sources)
    }

    /// Renames a cached page and rewrites matching wikilinks outside inline backticks.
    pub fn rename_page(
        &mut self,
        old_slug: &str,
        new_rel_path: &str,
        old_title: &str,
        new_title: &str,
    ) -> Result<usize, MobileError> {
        if old_slug.is_empty()
            || old_slug.trim().is_empty()
            || old_slug.len() > 128
            || old_slug.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(MobileError::Codec("invalid source page slug".to_owned()));
        }
        if !is_safe_vault_rel_path(new_rel_path) {
            return Err(MobileError::Codec("unsafe outliner target path".to_owned()));
        }
        if new_rel_path.starts_with("journals/") {
            return Err(MobileError::Codec(
                "journal pages cannot be targeted by rename".to_owned(),
            ));
        }
        if !new_rel_path.ends_with(".md") && !new_rel_path.ends_with(".org") {
            return Err(MobileError::Codec(
                "rename destination must end in .md or .org".to_owned(),
            ));
        }
        let old_t = old_title.trim();
        let new_t = new_title.trim();
        if new_title.chars().any(srx_proto::is_invisible_or_control)
            || new_t.is_empty()
            || new_t.len() > 128
            || new_t.contains('\n')
            || new_t.contains('\r')
            || new_t.contains("[[")
            || new_t.contains("]]")
            || new_t.contains("][")
            || new_t.contains('`')
        {
            return Err(MobileError::Codec(
                "new page title must be 1..=128 clean UTF-8 bytes".to_owned(),
            ));
        }
        if matches!(
            self.secrets.scan(new_t.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::Codec(
                "secret detected in new page title; rename blocked".to_owned(),
            ));
        }
        let old_key = old_slug.trim().to_ascii_lowercase();
        let new_key = slug_from_rel_path(new_rel_path);
        let Some(existing) = self.pages.get(&old_key) else {
            return Err(MobileError::Codec("page not found".to_owned()));
        };
        if existing.rel_path.starts_with("journals/") {
            return Err(MobileError::Codec(
                "journal pages cannot be renamed".to_owned(),
            ));
        }
        if new_key != old_key && self.pages.contains_key(&new_key) {
            return Err(MobileError::Codec(
                "destination page already exists".to_owned(),
            ));
        }
        let Some(mut moved) = self.pages.remove(&old_key) else {
            return Err(MobileError::Codec("page not found".to_owned()));
        };
        moved.rel_path = new_rel_path.to_owned();
        self.pages.insert(new_key.clone(), moved);
        if self.active_slug.as_deref() == Some(old_key.as_str()) {
            self.active_slug = Some(new_key.clone());
            self.active_rel_path = Some(new_rel_path.to_owned());
        }

        let matches_old = |candidate: &str| -> bool {
            let c = candidate.trim();
            (!old_t.is_empty() && c.eq_ignore_ascii_case(old_t))
                || (!old_key.is_empty() && c.eq_ignore_ascii_case(&old_key))
        };

        let mut updated_pages = 0usize;
        for page in self.pages.values_mut() {
            let mut page_changed = false;
            for block in &mut page.blocks {
                let mut out = String::with_capacity(block.len());
                let mut changed = false;
                let mut in_code = false;
                let mut i = 0usize;
                while i < block.len() {
                    let Some(rest) = block.get(i..) else {
                        break;
                    };
                    if rest.starts_with('`') {
                        in_code = !in_code;
                        out.push('`');
                        i += 1;
                        continue;
                    }
                    if !in_code
                        && rest.starts_with("[[")
                        && let Some(after_open) = rest.get(2..)
                        && let Some(close_rel) = after_open.find("]]")
                        && let Some(inner) = after_open.get(..close_rel)
                    {
                        if let Some((target, label)) = inner.split_once("][")
                            && matches_old(target)
                        {
                            out.push_str("[[");
                            out.push_str(new_t);
                            out.push_str("][");
                            out.push_str(label);
                            out.push_str("]]");
                            i += 4 + close_rel;
                            changed = true;
                            continue;
                        } else if !inner.contains("][") && matches_old(inner) {
                            out.push_str("[[");
                            out.push_str(new_t);
                            out.push_str("]]");
                            i += 4 + close_rel;
                            changed = true;
                            continue;
                        }
                    }
                    let Some(ch) = rest.chars().next() else {
                        break;
                    };
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if changed {
                    *block = out;
                    page_changed = true;
                }
            }
            if page_changed {
                page.rebuild_links();
                updated_pages = updated_pages.saturating_add(1);
            }
        }
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(updated_pages)
    }

    /// Safely deletes a cached non-journal page after confirming its slug and returns broken backlink count.
    pub fn delete_page(&mut self, slug: &str, confirm_title: &str) -> Result<usize, MobileError> {
        let confirm = confirm_title.trim();
        if confirm.is_empty() || confirm.chars().any(char::is_control) {
            return Err(MobileError::Codec("invalid confirm_title".to_owned()));
        }
        let page_key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get(&page_key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let j_prefix = format!(
            "{}/",
            self.settings
                .journals_dir
                .trim_end_matches('/')
                .to_ascii_lowercase()
        );
        if page.rel_path.to_ascii_lowercase().starts_with(&j_prefix) {
            return Err(MobileError::Codec(
                "journal pages cannot be deleted".to_owned(),
            ));
        }
        if !confirm.eq_ignore_ascii_case(&page_key) {
            return Err(MobileError::Codec(
                "confirm_title does not match page slug".to_owned(),
            ));
        }
        let broken_backlinks = self
            .pages
            .iter()
            .filter(|(k, p)| k.as_str() != page_key.as_str() && p.links.contains(&page_key))
            .count();
        self.pages.remove(&page_key);
        if self
            .settings
            .default_home
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&page_key))
        {
            self.settings.default_home = None;
        }
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(broken_backlinks)
    }

    /// Sets, updates, or clears `SCHEDULED:` / `DEADLINE:` planning dates on a cached block.
    pub fn set_block_planning(
        &mut self,
        slug: &str,
        block_idx: usize,
        is_deadline: bool,
        date_ymd: Option<&str>,
        repeater: Option<&str>,
    ) -> Result<(), MobileError> {
        const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        let kw = if is_deadline {
            "DEADLINE:"
        } else {
            "SCHEDULED:"
        };
        let new_token = match date_ymd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let mut parts = raw.split('-');
                let (Some(ys), Some(ms), Some(ds), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err(MobileError::Codec("date must be YYYY-MM-DD".to_owned()));
                };
                if ys.len() != 4 || ms.len() != 2 || ds.len() != 2 {
                    return Err(MobileError::Codec("date must be YYYY-MM-DD".to_owned()));
                }
                let (Ok(year), Ok(month), Ok(day)) =
                    (ys.parse::<i64>(), ms.parse::<u32>(), ds.parse::<u32>())
                else {
                    return Err(MobileError::Codec("invalid date digits".to_owned()));
                };
                if !(1970..=2999).contains(&year)
                    || !(1..=12).contains(&month)
                    || !(1..=31).contains(&day)
                {
                    return Err(MobileError::Codec("date out of range".to_owned()));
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
                // Round-trip check rejects dates such as 2026-02-30.
                let z = days.saturating_add(719_468);
                let era2 = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
                let doe2 = (z - era2 * 146_097) as u64;
                let yoe2 = (doe2 - doe2 / 1460 + doe2 / 36_524 - doe2 / 146_096) / 365;
                let y2 = yoe2 as i64 + era2 * 400;
                let doy2 = doe2 - (365 * yoe2 + yoe2 / 4 - yoe2 / 100);
                let mp2 = (5 * doy2 + 2) / 153;
                let d2 = (doy2 - (153 * mp2 + 2) / 5 + 1) as u32;
                let m2 = (if mp2 < 10 { mp2 + 3 } else { mp2 - 9 }) as u32;
                let ry = y2 + i64::from(m2 <= 2);
                if (ry, m2, d2) != (year, month, day) {
                    return Err(MobileError::Codec("invalid calendar date".to_owned()));
                }
                let dow = WEEKDAYS
                    .get((days.saturating_add(3).rem_euclid(7)) as usize)
                    .copied()
                    .unwrap_or("Thu");
                let rep_opt = repeater.map(str::trim).filter(|s| !s.is_empty());
                if let Some(r) = rep_opt {
                    let body = r
                        .strip_prefix("++")
                        .or_else(|| r.strip_prefix(".+"))
                        .or_else(|| r.strip_prefix('+'))
                        .ok_or_else(|| MobileError::Codec("invalid repeater prefix".to_owned()))?;
                    if body.len() < 2 || body.len() > 4 {
                        return Err(MobileError::Codec("invalid repeater".to_owned()));
                    }
                    let (n_s, u_s) = body.split_at(body.len() - 1);
                    if !matches!(u_s, "h" | "d" | "w" | "m" | "y")
                        || n_s.parse::<u32>().map_or(true, |v| v == 0)
                    {
                        return Err(MobileError::Codec("invalid repeater".to_owned()));
                    }
                    Some(format!("{kw} <{year:04}-{month:02}-{day:02} {dow} {r}>"))
                } else {
                    Some(format!("{kw} <{year:04}-{month:02}-{day:02} {dow}>"))
                }
            }
            None => None,
        };
        let key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get_mut(&key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let block = page
            .blocks
            .get_mut(block_idx)
            .ok_or_else(|| MobileError::Codec("block index out of range".to_owned()))?;
        let kw_lower = kw.to_ascii_lowercase();
        let block_lower = block.to_ascii_lowercase();
        if let Some(pos) = block_lower.find(&kw_lower)
            && let Some(after) = block.get(pos + kw.len()..)
            && let Some(ws) = after.find('<')
            && let Some(close) = after.get(ws..).and_then(|s| s.find('>'))
        {
            let tok_end = pos + kw.len() + ws + close + 1;
            let mut next = String::with_capacity(block.len() + 32);
            if let Some(prefix) = block.get(..pos) {
                next.push_str(prefix);
            }
            if let Some(tok) = new_token {
                next.push_str(&tok);
            }
            if let Some(suffix) = block.get(tok_end..) {
                next.push_str(suffix);
            }
            *block = next.trim_end().to_owned();
        } else if let Some(tok) = new_token {
            if !block.is_empty() && !block.ends_with('\n') {
                block.push('\n');
            }
            block.push_str(&tok);
        }
        page.rebuild_links();
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(())
    }

    /// Upserts or deletes a `key:: value` property line on a cached block.
    pub fn set_block_property(
        &mut self,
        slug: &str,
        block_idx: usize,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), MobileError> {
        let key_t = key.trim();
        let kbytes = key_t.as_bytes();
        if kbytes.is_empty()
            || kbytes.len() > 64
            || !kbytes[0].is_ascii_alphabetic()
            || !kbytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(MobileError::Codec("invalid property key".to_owned()));
        }
        let val_opt = value.map(str::trim).filter(|v| !v.is_empty());
        if let Some(val) = val_opt {
            if val.len() > 512 || val.contains('\n') || val.contains('\r') {
                return Err(MobileError::Codec("invalid property value".to_owned()));
            }
            if matches!(
                self.secrets.scan(val.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                return Err(MobileError::Codec(
                    "secret detected in property value".to_owned(),
                ));
            }
        }
        let page_key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get_mut(&page_key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let block = page
            .blocks
            .get_mut(block_idx)
            .ok_or_else(|| MobileError::Codec("block index out of range".to_owned()))?;
        let needle = format!("{}::", key_t.to_ascii_lowercase());
        let mut lines: Vec<String> = block.lines().map(str::to_owned).collect();
        if let Some(pos) = lines
            .iter()
            .position(|l| l.trim().to_ascii_lowercase().starts_with(&needle))
        {
            if let Some(val) = val_opt {
                lines[pos] = format!("{key_t}:: {val}");
            } else {
                lines.remove(pos);
            }
        } else if let Some(val) = val_opt {
            lines.push(format!("{key_t}:: {val}"));
        }
        *block = lines.join("\n");
        page.rebuild_links();
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(())
    }

    /// Returns cached page-level properties for `slug`, if present.
    pub fn page_properties(&self, slug: &str) -> Option<&BTreeMap<String, String>> {
        let page_key = slug.trim().to_ascii_lowercase();
        self.pages.get(&page_key).map(|p| &p.page_properties)
    }

    /// Upserts or deletes a page-level property on a cached page (`zero srx-editor`).
    pub fn set_page_property(
        &mut self,
        slug: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), MobileError> {
        let key_t = key.trim();
        let kbytes = key_t.as_bytes();
        if kbytes.is_empty()
            || kbytes.len() > 64
            || !kbytes[0].is_ascii_alphabetic()
            || !kbytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(MobileError::Codec("invalid page property key".to_owned()));
        }
        if matches!(
            self.secrets.scan(key_t.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::Codec(
                "secret detected in page property key".to_owned(),
            ));
        }
        let val_opt = value.map(str::trim).filter(|v| !v.is_empty());
        if let Some(val) = val_opt {
            if val.len() > 512 || val.contains('\n') || val.contains('\r') {
                return Err(MobileError::Codec("invalid page property value".to_owned()));
            }
            if matches!(
                self.secrets.scan(val.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                return Err(MobileError::Codec(
                    "secret detected in page property value".to_owned(),
                ));
            }
        }
        let page_key = slug.trim().to_ascii_lowercase();
        let page = self
            .pages
            .get_mut(&page_key)
            .ok_or_else(|| MobileError::Codec(format!("page not found: {slug}")))?;
        let prop_key = key_t.to_ascii_lowercase();
        if let Some(val) = val_opt {
            page.page_properties.insert(prop_key, val.to_owned());
        } else {
            page.page_properties.remove(&prop_key);
        }
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(())
    }

    fn count_neighbors(&self, center_slug: &str, depth: u8) -> (u32, Vec<String>) {
        let max_depth = depth.clamp(1, 2);
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (src, page) in &self.pages {
            for dst in &page.links {
                adj.entry(src.clone()).or_default().insert(dst.clone());
                adj.entry(dst.clone()).or_default().insert(src.clone());
            }
        }
        let mut visited = BTreeSet::new();
        visited.insert(center_slug.to_owned());
        let mut frontier = vec![center_slug.to_owned()];
        let mut found = Vec::new();
        for _ in 0..max_depth {
            let mut next_frontier = Vec::new();
            for node in frontier {
                if let Some(peers) = adj.get(&node) {
                    for peer in peers {
                        if visited.insert(peer.clone()) {
                            found.push(peer.clone());
                            next_frontier.push(peer.clone());
                        }
                    }
                }
            }
            frontier = next_frontier;
        }
        let count = u32::try_from(found.len()).unwrap_or(u32::MAX);
        (count, found)
    }

    fn summary_for_slug(&self, slug: &str, diagnostic: Option<String>) -> OutlinerFrameResponse {
        let rel_path = self.pages.get(slug).map(|p| p.rel_path.clone());
        let blocks_rendered = self
            .pages
            .get(slug)
            .map_or(0, |p| u32::try_from(p.blocks.len()).unwrap_or(u32::MAX));
        let (backlink_count, _) = self.count_backlinks(slug, false);
        let (neighbor_count, _) = self.count_neighbors(slug, 1);
        OutlinerFrameResponse {
            graph_rev: self.graph_rev,
            active_slug: Some(slug.to_owned()),
            rel_path,
            blocks_rendered,
            backlink_count,
            neighbor_count,
            diagnostic,
        }
    }

    fn validate_block_text(&self, raw: &str) -> Result<String, MobileError> {
        if raw.len() > MAX_MOBILE_OUTLINER_BLOCK_BYTES {
            return Err(MobileError::DraftTooLarge {
                bytes: raw.len(),
                max_bytes: MAX_MOBILE_OUTLINER_BLOCK_BYTES,
            });
        }
        if matches!(
            self.secrets.scan(raw.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::SecretBlocked);
        }
        let clean = scrub_text(raw);
        if clean.trim().is_empty() {
            return Err(MobileError::Codec(
                "outliner block text is empty".to_owned(),
            ));
        }
        Ok(clean)
    }

    /// Executes one cross-surface `OutlinerFrameRequest` against this store.
    pub fn handle_frame(
        &mut self,
        frame: OutlinerFrameRequest,
        surface: SurfaceKind,
    ) -> Result<OutlinerFrameResponse, MobileError> {
        if let Some(target) = frame.target.as_deref()
            && !is_safe_vault_rel_path(target)
        {
            return Err(MobileError::Codec(format!(
                "unsafe outliner target path: {target}"
            )));
        }
        if let Some(expr) = frame.query_expr.as_deref()
            && expr.len() > MAX_MOBILE_OUTLINER_QUERY_BYTES
        {
            return Err(MobileError::Codec(
                "outliner query expression exceeds cap".to_owned(),
            ));
        }

        let is_tv = surface == SurfaceKind::TvKiosk;
        match frame.action {
            OutlinerFrameAction::OpenJournal => {
                let rel = frame
                    .target
                    .unwrap_or_else(|| "journals/today.md".to_owned());
                let slug = self.ensure_page(&rel)?;
                self.record_visit(&slug);
                self.active_slug = Some(slug.clone());
                self.active_rel_path = Some(rel);
                let diag = is_tv.then(|| "read-only tv kiosk".to_owned());
                Ok(self.summary_for_slug(&slug, diag))
            }
            OutlinerFrameAction::OpenPage => {
                let rel = frame
                    .target
                    .or_else(|| self.active_rel_path.clone())
                    .unwrap_or_else(|| "pages/index.md".to_owned());
                let req_slug = slug_from_rel_path(&rel).to_ascii_lowercase();
                let (slug, resolved_rel) = if !self.pages.contains_key(&req_slug)
                    && let Some((canon_slug, canon_page)) =
                        self.find_mobile_page_or_alias(&req_slug)
                {
                    (canon_slug, canon_page.rel_path.clone())
                } else {
                    (self.ensure_page(&rel)?, rel)
                };
                self.record_visit(&slug);
                self.active_slug = Some(slug.clone());
                self.active_rel_path = Some(resolved_rel);
                self.zoomed_block = None;
                let diag = is_tv.then(|| "read-only tv kiosk".to_owned());
                Ok(self.summary_for_slug(&slug, diag))
            }
            OutlinerFrameAction::AppendBlock => {
                if is_tv {
                    return Err(MobileError::TvRemoteConfirmRejected);
                }
                let raw_text = frame.query_expr.unwrap_or_default();
                let clean = self.validate_block_text(&raw_text)?;
                let rel = frame
                    .target
                    .or_else(|| self.active_rel_path.clone())
                    .unwrap_or_else(|| "journals/today.md".to_owned());
                let slug = self.ensure_page(&rel)?;
                let page = self
                    .pages
                    .get_mut(&slug)
                    .ok_or_else(|| MobileError::Codec("outliner page missing".to_owned()))?;
                if page.blocks.len() >= MAX_MOBILE_OUTLINER_BLOCKS_PER_PAGE {
                    return Err(MobileError::Codec(
                        "mobile outliner block cap reached".to_owned(),
                    ));
                }
                page.blocks.push(clean);
                page.rebuild_links();
                self.active_slug = Some(slug.clone());
                self.active_rel_path = Some(rel);
                self.graph_rev = self.graph_rev.saturating_add(1);
                Ok(self.summary_for_slug(&slug, None))
            }
            OutlinerFrameAction::PatchBlock => {
                if is_tv {
                    return Err(MobileError::TvRemoteConfirmRejected);
                }
                let raw_text = frame.query_expr.unwrap_or_default();
                let (maybe_idx, body_raw) = match raw_text.split_once(':') {
                    Some((idx_str, rest)) => match idx_str.trim().parse::<usize>() {
                        Ok(i) => (Some(i), rest),
                        Err(_) => (None, raw_text.as_str()),
                    },
                    None => (None, raw_text.as_str()),
                };
                let clean = self.validate_block_text(body_raw)?;
                let rel = frame
                    .target
                    .or_else(|| self.active_rel_path.clone())
                    .unwrap_or_else(|| "journals/today.md".to_owned());
                let slug = self.ensure_page(&rel)?;
                let page = self
                    .pages
                    .get_mut(&slug)
                    .ok_or_else(|| MobileError::Codec("outliner page missing".to_owned()))?;
                match maybe_idx {
                    Some(idx) if idx < page.blocks.len() => {
                        page.blocks[idx] = clean;
                    }
                    Some(_) => {
                        return Err(MobileError::Codec(
                            "patch block index out of bounds".to_owned(),
                        ));
                    }
                    None => {
                        if let Some(last) = page.blocks.last_mut() {
                            *last = clean;
                        } else {
                            page.blocks.push(clean);
                        }
                    }
                }
                page.rebuild_links();
                self.active_slug = Some(slug.clone());
                self.active_rel_path = Some(rel);
                self.graph_rev = self.graph_rev.saturating_add(1);
                Ok(self.summary_for_slug(&slug, None))
            }
            OutlinerFrameAction::Query => {
                let raw_expr = scrub_text(&frame.query_expr.unwrap_or_default());
                let trimmed_expr = raw_expr.trim();
                let upper_expr = trimmed_expr.to_ascii_uppercase();
                if trimmed_expr.contains(":view") || upper_expr.contains("#+BEGIN_QUERY") {
                    return Ok(OutlinerFrameResponse {
                        graph_rev: self.graph_rev,
                        active_slug: self.active_slug.clone(),
                        rel_path: self.active_rel_path.clone(),
                        blocks_rendered: 0,
                        backlink_count: 0,
                        neighbor_count: 0,
                        diagnostic: Some(
                            "unsupported query: :view lambdas and #+BEGIN_QUERY rejected offline"
                                .to_owned(),
                        ),
                    });
                }
                let cap = usize::try_from(frame.limit).unwrap_or(64).clamp(1, 256);
                let mut matches = Vec::new();
                for (slug, page) in &self.pages {
                    for block in &page.blocks {
                        if matches_mobile_query(slug, block, trimmed_expr) {
                            matches.push(format!("{slug}: {block}"));
                            if matches.len() >= cap {
                                break;
                            }
                        }
                    }
                    if matches.len() >= cap {
                        break;
                    }
                }
                let matched_count = u32::try_from(matches.len()).unwrap_or(u32::MAX);
                let diag = if matches.is_empty() {
                    Some("0 matches".to_owned())
                } else {
                    let preview: Vec<&str> = matches.iter().take(4).map(String::as_str).collect();
                    Some(preview.join(" | "))
                };
                Ok(OutlinerFrameResponse {
                    graph_rev: self.graph_rev,
                    active_slug: self.active_slug.clone(),
                    rel_path: self.active_rel_path.clone(),
                    blocks_rendered: matched_count,
                    backlink_count: 0,
                    neighbor_count: 0,
                    diagnostic: diag,
                })
            }
            OutlinerFrameAction::Backlinks => {
                let slug = frame
                    .target
                    .as_deref()
                    .map(slug_from_rel_path)
                    .or_else(|| self.active_slug.clone())
                    .unwrap_or_default();
                let (backlink_count, sources) = self.count_backlinks(&slug, frame.include_unlinked);
                let diag = if sources.is_empty() {
                    None
                } else {
                    let preview: Vec<&str> = sources.iter().take(8).map(String::as_str).collect();
                    Some(format!("backlinks: {}", preview.join(", ")))
                };
                Ok(OutlinerFrameResponse {
                    graph_rev: self.graph_rev,
                    active_slug: (!slug.is_empty()).then_some(slug.clone()),
                    rel_path: self.pages.get(&slug).map(|p| p.rel_path.clone()),
                    blocks_rendered: self
                        .pages
                        .get(&slug)
                        .map_or(0, |p| u32::try_from(p.blocks.len()).unwrap_or(u32::MAX)),
                    backlink_count,
                    neighbor_count: self.count_neighbors(&slug, 1).0,
                    diagnostic: diag,
                })
            }
            OutlinerFrameAction::Neighbors => {
                let slug = frame
                    .target
                    .as_deref()
                    .map(slug_from_rel_path)
                    .or_else(|| self.active_slug.clone())
                    .unwrap_or_default();
                let (neighbor_count, peers) = self.count_neighbors(&slug, frame.depth);
                let diag = if peers.is_empty() {
                    None
                } else {
                    let preview: Vec<&str> = peers.iter().take(8).map(String::as_str).collect();
                    Some(format!("neighbors: {}", preview.join(", ")))
                };
                Ok(OutlinerFrameResponse {
                    graph_rev: self.graph_rev,
                    active_slug: (!slug.is_empty()).then_some(slug.clone()),
                    rel_path: self.pages.get(&slug).map(|p| p.rel_path.clone()),
                    blocks_rendered: self
                        .pages
                        .get(&slug)
                        .map_or(0, |p| u32::try_from(p.blocks.len()).unwrap_or(u32::MAX)),
                    backlink_count: self.count_backlinks(&slug, false).0,
                    neighbor_count,
                    diagnostic: diag,
                })
            }
        }
    }

    /// Projects cached vault pages onto a [`crate::widgets::MobileTreeView`] snapshot.
    #[must_use]
    pub fn tree_view_widget(
        &self,
        filter: &str,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTreeView {
        let mut nodes = vec![srx_kit::TreeNodeModel::branch(1, None, 0, "vault", true)];
        for (idx, (slug, page)) in self.pages.iter().enumerate() {
            let label = if page.rel_path.is_empty() {
                slug.as_str()
            } else {
                page.rel_path.as_str()
            };
            nodes.push(srx_kit::TreeNodeModel::leaf(
                (idx + 2) as u64,
                Some(0),
                1,
                label,
            ));
        }
        let mut model = srx_kit::TreeViewModel::new(1, "Vault Pages", nodes);
        if !filter.is_empty() {
            model.set_filter(filter);
        }
        crate::widgets::MobileTreeView::from_model("outliner-tree", &model, form)
    }

    /// Projects the active vault page path onto a [`crate::widgets::MobileCrumbTrailView`] snapshot.
    #[must_use]
    pub fn crumb_trail_widget(&self, max_chars: usize) -> crate::widgets::MobileCrumbTrailView {
        let path = self
            .active_rel_path
            .as_deref()
            .or_else(|| {
                self.active_slug
                    .as_deref()
                    .and_then(|s| self.pages.get(s).map(|p| p.rel_path.as_str()))
            })
            .unwrap_or("vault");
        let mut segments: Vec<srx_kit::CrumbSegment> = path
            .split('/')
            .filter(|seg| !seg.is_empty())
            .enumerate()
            .map(|(idx, seg)| srx_kit::CrumbSegment::new((idx + 1) as u64, seg))
            .collect();
        if let Some(z) = self.zoomed_block {
            let next_id = segments.len().saturating_add(1) as u64;
            segments.push(srx_kit::CrumbSegment::new(next_id, format!("block#{z}")));
        }
        let model = srx_kit::CrumbTrailModel::new(1, "Outliner Path", segments);
        crate::widgets::MobileCrumbTrailView::from_model("outliner-crumbs", &model, max_chars)
    }

    /// Applies one replayed offline outliner draft if it does not require approval.
    pub fn apply_replayed_draft(
        &mut self,
        draft: &OfflineDraft,
    ) -> Result<Option<OutlinerFrameResponse>, MobileError> {
        if draft.requires_approval {
            return Ok(None);
        }
        let Some(rel_path) = draft.target_rel_path.as_deref() else {
            return Ok(None);
        };
        let clean = self.validate_block_text(&draft.body)?;
        let slug = self.ensure_page(rel_path)?;
        let page = self
            .pages
            .get_mut(&slug)
            .ok_or_else(|| MobileError::Codec("outliner page missing".to_owned()))?;
        if page.blocks.len() >= MAX_MOBILE_OUTLINER_BLOCKS_PER_PAGE {
            return Err(MobileError::Codec(
                "mobile outliner block cap reached".to_owned(),
            ));
        }
        page.blocks.push(clean);
        page.rebuild_links();
        self.active_slug = Some(slug.clone());
        self.active_rel_path = Some(rel_path.to_owned());
        self.graph_rev = self.graph_rev.saturating_add(1);
        Ok(Some(self.summary_for_slug(
            &slug,
            Some("replayed offline draft".to_owned()),
        )))
    }
}

fn is_windows_reserved_dir_name(raw: &str) -> bool {
    matches!(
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

/// One cumulative breadcrumb segment for a mobile namespace slug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileNamespaceCrumb {
    pub label: String,
    pub full_slug: String,
}

/// One descendant page node inside a mobile namespace listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileNamespaceChild {
    pub slug: String,
    pub rel_path: String,
    pub leaf: String,
    pub depth: usize,
    pub direct_child: bool,
}

fn normalize_mobile_namespace_slug(raw: &str) -> Option<String> {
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
        if segs.len() > 16 {
            return None;
        }
    }
    (!segs.is_empty()).then(|| segs.join("/"))
}

fn has_unlinked_plain_mention(line: &str, needle: &str) -> bool {
    let lower_line = line.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if lower_needle.is_empty() {
        return false;
    }
    let mut masked = vec![false; lower_line.len()];
    let mut in_code = false;
    let mut in_link = false;
    let bytes = lower_line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'`') {
            in_code = !in_code;
            if let Some(slot) = masked.get_mut(i) {
                *slot = true;
            }
            i += 1;
            continue;
        }
        if !in_code && bytes.get(i) == Some(&b'[') && bytes.get(i + 1) == Some(&b'[') {
            in_link = true;
            if let Some(slot) = masked.get_mut(i) {
                *slot = true;
            }
            if let Some(slot) = masked.get_mut(i + 1) {
                *slot = true;
            }
            i += 2;
            continue;
        }
        if in_link && bytes.get(i) == Some(&b']') && bytes.get(i + 1) == Some(&b']') {
            if let Some(slot) = masked.get_mut(i) {
                *slot = true;
            }
            if let Some(slot) = masked.get_mut(i + 1) {
                *slot = true;
            }
            in_link = false;
            i += 2;
            continue;
        }
        if (in_code || in_link)
            && let Some(slot) = masked.get_mut(i)
        {
            *slot = true;
        }
        i += 1;
    }
    let mut search_from = 0usize;
    while let Some(rel) = lower_line
        .get(search_from..)
        .and_then(|s| s.find(&lower_needle))
    {
        let start = search_from.saturating_add(rel);
        let end = start.saturating_add(lower_needle.len());
        let is_masked = masked.get(start..end).is_some_and(|m| m.iter().any(|&v| v));
        let left_ok = start == 0
            || lower_line
                .get(..start)
                .and_then(|s| s.chars().next_back())
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        let right_ok = end >= lower_line.len()
            || lower_line
                .get(end..)
                .and_then(|s| s.chars().next())
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        if !is_masked && left_ok && right_ok {
            return true;
        }
        search_from = start.saturating_add(1);
    }
    false
}

/// One row projected by [`MobileOutlinerStore::query_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileQueryTableRow {
    pub page: String,
    pub task: String,
    pub priority: String,
    pub block: String,
}

/// Sorted, secret-redacted mobile query table projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileQueryTable {
    pub columns: Vec<String>,
    pub rows: Vec<MobileQueryTableRow>,
}

fn extract_mobile_task_marker(body: &str) -> &'static str {
    let first = body.split_whitespace().next().unwrap_or("");
    match first {
        "TODO" => "TODO",
        "DOING" => "DOING",
        "DONE" => "DONE",
        "LATER" => "LATER",
        "NOW" => "NOW",
        "WAITING" => "WAITING",
        "CANCELED" => "CANCELED",
        "CANCELLED" => "CANCELLED",
        _ => "NOTE",
    }
}

fn extract_mobile_priority(body: &str) -> &'static str {
    if body.contains("[#A]") {
        "[#A]"
    } else if body.contains("[#B]") {
        "[#B]"
    } else if body.contains("[#C]") {
        "[#C]"
    } else {
        "-"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MobileTransclusionKind {
    BlockRef,
    EmbedBlock,
    EmbedPage,
}

#[derive(Debug, Clone)]
struct MobileTransclusionToken {
    kind: MobileTransclusionKind,
    target: String,
    key: String,
    raw: String,
}

fn truncate_mobile_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3).min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text.get(..end).unwrap_or("").trim_end().to_owned();
    out.push_str("...");
    out
}

fn extract_mobile_transclusion_tokens(line: &str) -> Vec<MobileTransclusionToken> {
    let mut out = Vec::new();
    let mut rest = line;
    while out.len() < 16 {
        let Some(pos) = rest.find("{{embed ") else {
            break;
        };
        let after = rest.get(pos.saturating_add(8)..).unwrap_or("");
        let Some(end) = after.find("}}") else {
            break;
        };
        let inner = after.get(..end).unwrap_or("").trim();
        let raw = format!("{{{{embed {inner}}}}}");
        if let Some(u) = inner.strip_prefix("((").and_then(|s| s.strip_suffix("))")) {
            let id = u.trim();
            if !id.is_empty() {
                out.push(MobileTransclusionToken {
                    kind: MobileTransclusionKind::EmbedBlock,
                    target: id.to_owned(),
                    key: format!("embed:(({id}))"),
                    raw,
                });
            }
        } else if let Some(p) = inner.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let slug = p.trim();
            if !slug.is_empty() {
                out.push(MobileTransclusionToken {
                    kind: MobileTransclusionKind::EmbedPage,
                    target: slug.to_owned(),
                    key: format!("[[{}]]", slug.to_ascii_lowercase()),
                    raw,
                });
            }
        }
        rest = after.get(end.saturating_add(2)..).unwrap_or("");
    }
    let mut ref_rest = line;
    while out.len() < 16 {
        let Some(pos) = ref_rest.find("((") else {
            break;
        };
        let after = ref_rest.get(pos.saturating_add(2)..).unwrap_or("");
        let Some(end) = after.find("))") else {
            break;
        };
        let id = after.get(..end).unwrap_or("").trim();
        if !id.is_empty()
            && !id.contains('(')
            && !id.contains(')')
            && !line.contains(&format!("{{{{embed (({id}))}}}}"))
        {
            out.push(MobileTransclusionToken {
                kind: MobileTransclusionKind::BlockRef,
                target: id.to_owned(),
                key: format!("(({id}))"),
                raw: format!("(({id}))"),
            });
        }
        ref_rest = after.get(end.saturating_add(2)..).unwrap_or("");
    }
    out
}

/// Validates and normalizes a vault-local raster asset path (`assets/<name>.(png|jpg|jpeg|webp)`).
pub fn normalize_mobile_vault_asset_path(raw: &str) -> Option<String> {
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix("file:") {
        s = stripped;
    }
    if let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("../") {
        s = stripped;
    }
    let rest = s.strip_prefix("assets/")?;
    if rest.is_empty()
        || rest.len() > 120
        || rest.starts_with('.')
        || rest.contains('/')
        || rest.contains('\\')
        || rest.contains("..")
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    if !(lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp"))
    {
        return None;
    }
    Some(format!("assets/{rest}"))
}

/// Extracts deduplicated safe vault raster asset paths from Markdown/Org block text (cap `16`).
pub fn extract_block_asset_paths(block: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = block;
    while out.len() < 16 {
        let Some(pos) = rest.find("![") else {
            break;
        };
        let after_bang = rest.get(pos.saturating_add(2)..).unwrap_or("");
        let Some(mid) = after_bang.find("](") else {
            rest = after_bang;
            continue;
        };
        let after_mid = after_bang.get(mid.saturating_add(2)..).unwrap_or("");
        let Some(end) = after_mid.find(')') else {
            break;
        };
        let target = after_mid.get(..end).unwrap_or("");
        if let Some(norm) = normalize_mobile_vault_asset_path(target)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
        rest = after_mid.get(end.saturating_add(1)..).unwrap_or("");
    }
    let mut org_rest = block;
    while out.len() < 16 {
        let Some(pos) = org_rest.find("[[") else {
            break;
        };
        let after = org_rest.get(pos.saturating_add(2)..).unwrap_or("");
        let Some(end) = after.find("]]") else {
            break;
        };
        let inner = after.get(..end).unwrap_or("");
        let target = inner.split("][").next().unwrap_or("");
        if let Some(norm) = normalize_mobile_vault_asset_path(target)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
        org_rest = after.get(end.saturating_add(2)..).unwrap_or("");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_logseq_query_filters_and_rejects_view_lambdas() {
        let mut store = MobileOutlinerStore::new();
        let seed = [
            ("pages/arch.md", "- TODO [#A] Ship parser #core"),
            ("pages/arch.md", "- DONE Old draft #core"),
            ("pages/ops.md", "- DOING Rotate key #infra"),
        ];
        for (target, body) in seed {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    action: OutlinerFrameAction::AppendBlock,
                    target: Some(target.to_owned()),
                    query_expr: Some(body.to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 20,
                    vault_root: String::new(),
                },
                SurfaceKind::Mobile,
            );
        }

        let run_q = |store: &mut MobileOutlinerStore, expr: &str| {
            store.handle_frame(
                OutlinerFrameRequest {
                    action: OutlinerFrameAction::Query,
                    target: None,
                    query_expr: Some(expr.to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 20,
                    vault_root: String::new(),
                },
                SurfaceKind::Mobile,
            )
        };

        let and_res = run_q(&mut store, "{{query (and (task TODO) (tag core))}}");
        assert_eq!(and_res.map(|r| r.blocks_rendered).ok(), Some(1));

        let or_res = run_q(&mut store, "(or (priority A) (page ops))");
        assert_eq!(or_res.map(|r| r.blocks_rendered).ok(), Some(2));

        let not_res = run_q(&mut store, "(not (task DONE))");
        assert_eq!(not_res.map(|r| r.blocks_rendered).ok(), Some(2));

        let plain_res = run_q(&mut store, "Rotate key");
        assert_eq!(plain_res.map(|r| r.blocks_rendered).ok(), Some(1));

        let bad_view = run_q(&mut store, "(and (task TODO) (:view (fn [])))");
        assert_eq!(bad_view.as_ref().map(|r| r.blocks_rendered).ok(), Some(0));
        assert!(
            bad_view
                .ok()
                .and_then(|r| r.diagnostic)
                .is_some_and(|d| d.contains(":view"))
        );
    }

    #[test]
    fn mobile_namespaces_wikilinks_and_namespace_query_work() {
        assert_eq!(slug_from_rel_path("pages/Proj___Api.md"), "proj/api");
        assert_eq!(
            extract_wikilinks("See [[Proj/Api]] and [[../bad]] and [[/root]] and [[a//b]]"),
            vec!["proj/api".to_owned()]
        );
        assert!(matches_mobile_query(
            "proj/api",
            "- TODO Ship",
            "{{query (and (namespace proj) (task TODO DOING))}}"
        ));
        assert!(!matches_mobile_query(
            "project",
            "- TODO Ship",
            "{{query (namespace proj)}}"
        ));
    }

    #[test]
    fn mobile_canceled_property_and_page_tag_queries_work() {
        assert!(matches_mobile_query(
            "tasks",
            "- CANCELED Dropped",
            "{{query (task CANCELLED)}}"
        ));
        assert!(matches_mobile_query(
            "tasks",
            "- CANCELLED Dropped",
            "{{query (task CANCELED)}}"
        ));
        assert!(matches_mobile_query(
            "proj",
            "owner:: sarvex\nstatus:: Active\ntags:: rust, core\n- TODO Ship",
            "{{query (has-property owner)}}"
        ));
        assert!(matches_mobile_query(
            "proj",
            "status:: Active\ntype:: Project",
            "{{query (property status active)}}"
        ));
        assert!(matches_mobile_query(
            "proj",
            "type:: Project",
            "{{query (page-property type project)}}"
        ));
        assert!(matches_mobile_query(
            "proj",
            "tags:: rust, core",
            "{{query (page-tags rust)}}"
        ));
    }

    #[test]
    fn outliner_store_projects_tree_and_crumb_widget_snapshots() {
        let mut store = MobileOutlinerStore::new();
        let req = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::OpenPage,
            target: Some("notes/daily/2026-12-29.md".to_owned()),
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 16,
        };
        if let Err(e) = store.handle_frame(req, SurfaceKind::Mobile) {
            panic!("open page failed: {e}");
        }
        let tree = store.tree_view_widget("daily", crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(tree.rows.len(), 1);
        assert!(tree.rows[0].label.contains("2026-12-29.md"));
        assert_eq!(tree.rows[0].min_target_pt, 44);
        assert!(!tree.read_only);

        let tv_tree = store.tree_view_widget("", crate::widgets::MobileSurfaceForm::Tv10ft);
        assert_eq!(tv_tree.rows.len(), 2);
        assert_eq!(tv_tree.rows[0].label, "vault");
        assert_eq!(tv_tree.rows[0].min_target_pt, 64);
        assert!(tv_tree.read_only);

        let crumbs = store.crumb_trail_widget(64);
        assert_eq!(crumbs.id, "outliner-crumbs");
        assert!(crumbs.folded.contains("notes"));
        assert!(crumbs.folded.contains("2026-12-29.md"));
    }

    #[test]
    fn mobile_rename_page_updates_backlinks_and_rejects_collisions_or_secrets() {
        let mut store = MobileOutlinerStore::new();
        let src = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::OpenPage,
            target: Some("pages/old_note.md".to_owned()),
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 16,
        };
        let other = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::OpenPage,
            target: Some("pages/taken.md".to_owned()),
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 16,
        };
        assert!(store.handle_frame(src, SurfaceKind::Mobile).is_ok());
        assert!(store.handle_frame(other, SurfaceKind::Mobile).is_ok());
        let ref_req = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::OpenPage,
            target: Some("pages/ref.md".to_owned()),
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 16,
        };
        assert!(store.handle_frame(ref_req, SurfaceKind::Mobile).is_ok());
        if let Some(page) = store.pages.get_mut("ref") {
            page.blocks
                .push("- See [[Old Note]] and `[[Old Note]]`".to_owned());
            page.rebuild_links();
        }
        assert!(
            store
                .rename_page("old_note", "pages/taken.md", "Old Note", "Taken")
                .is_err()
        );
        assert!(
            store
                .rename_page(
                    "old_note",
                    "pages/new_note.md",
                    "Old Note",
                    "ghp_123456789012345678901234567890123456"
                )
                .is_err()
        );
        let updated = store.rename_page("old_note", "pages/new_note.md", "Old Note", "New Note");
        assert_eq!(updated.ok(), Some(1));
        assert!(store.page_blocks("old_note").is_none());
        assert!(store.page_blocks("new_note").is_some());
        assert_eq!(
            store.page_blocks("ref"),
            Some(&["- See [[New Note]] and `[[Old Note]]`".to_owned()][..])
        );

        // BiDi-split secret, BiDi override, and wikilink/backtick delimiters fail closed.
        for bad_title in [
            "ghp_\u{200B}1234567890abcdefghijklmnop",
            "New\u{202E}Title",
            "Bad]] [[Injected",
            "A][B",
            "Back`tick",
        ] {
            assert!(
                store
                    .rename_page("new_note", "pages/other.md", "New Note", bad_title)
                    .is_err(),
                "expected error for title {bad_title:?}"
            );
        }

        // Unsafe path error does not echo raw payload; journals/ and non-.md/.org fail closed.
        let unsafe_err = store
            .rename_page("new_note", "../escape.md", "New Note", "Safe")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!unsafe_err.is_empty() && !unsafe_err.contains("escape"));
        assert!(
            store
                .rename_page("new_note", "journals/2026_12_29.md", "New Note", "Safe")
                .is_err()
        );
        assert!(
            store
                .rename_page("new_note", "pages/bad.txt", "New Note", "Safe")
                .is_err()
        );
        assert!(
            store
                .handle_frame(
                    OutlinerFrameRequest {
                        vault_root: "/vault".to_owned(),
                        action: OutlinerFrameAction::OpenPage,
                        target: Some("journals/2026_12_29.md".to_owned()),
                        query_expr: None,
                        include_unlinked: false,
                        depth: 1,
                        limit: 16,
                    },
                    SurfaceKind::Mobile,
                )
                .is_ok()
        );
        assert!(
            store
                .rename_page("2026_12_29", "pages/from_journal.md", "2026_12_29", "Moved")
                .is_err()
        );
    }

    #[test]
    fn mobile_set_block_planning_and_property_validate_and_update() {
        let mut store = MobileOutlinerStore::new();
        let req = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::OpenPage,
            target: Some("pages/plan.md".to_owned()),
            query_expr: None,
            include_unlinked: false,
            depth: 1,
            limit: 16,
        };
        assert!(store.handle_frame(req, SurfaceKind::Mobile).is_ok());
        if let Some(page) = store.pages.get_mut("plan") {
            page.blocks.push("- TODO Ship mobile".to_owned());
        }
        assert!(
            store
                .set_block_planning("plan", 0, false, Some("2026-02-30"), None)
                .is_err()
        );
        assert!(
            store
                .set_block_planning("plan", 0, false, Some("2026-12-30"), Some("+1w"))
                .is_ok()
        );
        assert!(
            store
                .page_blocks("plan")
                .is_some_and(|b| b[0].contains("SCHEDULED: <2026-12-30 Wed +1w>"))
        );
        assert!(
            store
                .set_block_planning("plan", 0, false, None, None)
                .is_ok()
        );
        assert!(
            store
                .page_blocks("plan")
                .is_some_and(|b| !b[0].contains("SCHEDULED:"))
        );
        assert!(
            store
                .set_block_property(
                    "plan",
                    0,
                    "token",
                    Some("ghp_123456789012345678901234567890123456")
                )
                .is_err()
        );
        assert!(
            store
                .set_block_property("plan", 0, "owner", Some("sarvex"))
                .is_ok()
        );
        assert!(
            store
                .page_blocks("plan")
                .is_some_and(|b| b[0].contains("owner:: sarvex"))
        );
        assert!(store.set_block_property("plan", 0, "owner", None).is_ok());
        assert!(
            store
                .page_blocks("plan")
                .is_some_and(|b| !b[0].contains("owner::"))
        );
    }

    #[test]
    fn mobile_outliner_settings_update_validates_and_blocks_secrets() {
        let mut store = MobileOutlinerStore::new();
        assert!(
            store
                .update_settings(Some("rst"), None, None, None, None)
                .is_err()
        );
        assert!(
            store
                .update_settings(Some("\norg"), None, None, None, None)
                .is_err()
        );
        assert!(
            store
                .update_settings(None, Some("now\t"), None, None, None)
                .is_err()
        );
        let split_secret = format!(
            "{}{}\u{200b}{}",
            "ghp", "_", "123456789012345678901234567890123456"
        );
        for bad_home in [
            "ghp_123456789012345678901234567890123456",
            split_secret.as_str(),
            "Home\"",
            "Home#c",
            "[[a]]",
            "-flag",
            "Home\u{202e}",
        ] {
            assert!(
                store
                    .update_settings(None, None, Some(Some(bad_home)), None, None)
                    .is_err(),
                "expected rejection for default_home={bad_home:?}"
            );
        }
        for bad_dir in ["CON", "nul", "\npages", "pages\u{200b}"] {
            assert!(
                store
                    .update_settings(None, None, None, Some(bad_dir), None)
                    .is_err()
            );
            assert!(
                store
                    .update_settings(None, None, None, None, Some(bad_dir))
                    .is_err()
            );
        }
        assert!(
            store
                .update_settings(None, None, None, Some("notes"), Some("Notes"))
                .is_err()
        );
        assert!(
            store
                .update_settings(None, None, None, Some("journals"), None)
                .is_err()
        );
        let updated = store.update_settings(
            Some("org"),
            Some("now"),
            Some(Some("Home")),
            Some("notes"),
            Some("daily"),
        );
        assert!(updated.is_ok());
        assert_eq!(store.settings().preferred_format, "org");
        assert!(store.settings().preferred_workflow_later);
        assert_eq!(store.settings().default_home.as_deref(), Some("Home"));
        assert_eq!(store.settings().pages_dir, "notes");
        assert_eq!(store.settings().journals_dir, "daily");
    }

    #[test]
    fn mobile_page_properties_upsert_delete_and_block_secrets() {
        let mut store = MobileOutlinerStore::new();
        let _ = store.handle_frame(
            OutlinerFrameRequest {
                vault_root: "/vault".to_owned(),
                action: OutlinerFrameAction::OpenPage,
                target: Some("pages/plan.md".to_owned()),
                query_expr: None,
                include_unlinked: false,
                depth: 1,
                limit: 16,
            },
            SurfaceKind::Mobile,
        );
        assert!(
            store
                .set_page_property(
                    "plan",
                    "tok",
                    Some("ghp_123456789012345678901234567890123456")
                )
                .is_err()
        );
        assert!(store.set_page_property("plan", "1bad", Some("v")).is_err());
        assert!(
            store
                .set_page_property("plan", "alias", Some("mvp"))
                .is_ok()
        );
        assert_eq!(
            store
                .page_properties("plan")
                .and_then(|m| m.get("alias"))
                .map(String::as_str),
            Some("mvp")
        );
        assert!(store.set_page_property("plan", "alias", None).is_ok());
        assert!(
            store
                .page_properties("plan")
                .and_then(|m| m.get("alias"))
                .is_none()
        );
    }

    #[test]
    fn mobile_delete_page_counts_backlinks_clears_home_and_rejects_journals() {
        let mut store = MobileOutlinerStore::new();
        for path in ["pages/old.md", "pages/ref.md", "journals/2026_12_29.md"] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(path.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        if let Some(p) = store.pages.get_mut("ref") {
            p.blocks.push("- See [[old]]".to_owned());
            p.rebuild_links();
        }
        let _ = store.update_settings(None, None, Some(Some("old")), None, None);
        assert!(store.delete_page("2026_12_29", "2026_12_29").is_err());
        assert!(store.delete_page("old", "wrong").is_err());
        let broken = store
            .delete_page("old", "old")
            .unwrap_or_else(|e| panic!("mobile delete: {e}"));
        assert_eq!(broken, 1);
        assert!(store.page_blocks("old").is_none());
        assert!(store.settings().default_home.is_none());
    }

    #[test]
    fn mobile_macros_upsert_expand_delete_and_block_unsafe() {
        let mut store = MobileOutlinerStore::new();
        assert!(store.upsert_macro("video", Some("$1")).is_err());
        assert!(
            store
                .upsert_macro("bad", Some("<script>alert(1)</script>"))
                .is_err()
        );
        assert!(
            store
                .upsert_macro("leak", Some("ghp_123456789012345678901234567890123456"))
                .is_err()
        );
        assert!(store.upsert_macro("badge", Some("[$1] $2")).is_ok());
        assert_eq!(
            store.expand_macro("badge", &["MVP", "Ready"]),
            Some("[MVP] Ready".to_owned())
        );
        assert_eq!(
            store.expand_macro("badge", &["ok\u{202e}", "$1"]),
            Some("[ok] $1".to_owned())
        );
        assert!(store.upsert_macro("badge", None).is_ok());
        assert!(store.expand_macro("badge", &["MVP", "Ready"]).is_none());
    }

    #[test]
    fn mobile_asset_paths_normalize_extract_and_reject_svg_remote_traversal() {
        assert_eq!(
            normalize_mobile_vault_asset_path("../assets/ui.png").as_deref(),
            Some("assets/ui.png")
        );
        assert_eq!(
            normalize_mobile_vault_asset_path("file:./assets/pic.webp").as_deref(),
            Some("assets/pic.webp")
        );
        for bad in [
            "assets/evil.svg",
            "assets/evil.svgz",
            "https://example.com/a.png",
            "../../etc/passwd.png",
            "assets/.hidden.png",
            "assets/sub/a.png",
            "assets/a.png\u{202e}",
        ] {
            assert!(normalize_mobile_vault_asset_path(bad).is_none());
        }
        let block = "![One](../assets/one.png) ![Bad](../assets/evil.svg) [[file:../assets/two.jpg][Two]] [[assets/one.png]]";
        assert_eq!(
            extract_block_asset_paths(block),
            vec!["assets/one.png".to_owned(), "assets/two.jpg".to_owned()]
        );
    }

    #[test]
    fn mobile_zoom_crumb_and_insert_child_sibling_block_work_and_block_secrets() {
        let mut store = MobileOutlinerStore::new();
        let _ = store.handle_frame(
            OutlinerFrameRequest {
                vault_root: "/vault".to_owned(),
                action: OutlinerFrameAction::OpenPage,
                target: Some("pages/zoom.md".to_owned()),
                query_expr: None,
                include_unlinked: false,
                depth: 1,
                limit: 16,
            },
            SurfaceKind::Mobile,
        );
        if let Some(p) = store.pages.get_mut("zoom") {
            p.blocks = vec![
                "- Root".to_owned(),
                "  - Child".to_owned(),
                "- Sibling".to_owned(),
            ];
        }
        assert!(store.zoom_block(Some(9)).is_err());
        assert!(store.zoom_block(Some(1)).is_ok());
        assert!(store.crumb_trail_widget(64).folded.contains("block#1"));
        assert!(
            store
                .insert_block("zoom", 0, true, "ghp_123456789012345678901234567890123456")
                .is_err()
        );
        assert_eq!(store.insert_block("zoom", 0, true, "Added").ok(), Some(2));
        assert_eq!(
            store.page_blocks("zoom"),
            Some(
                [
                    "- Root".to_owned(),
                    "  - Child".to_owned(),
                    "  - Added".to_owned(),
                    "- Sibling".to_owned(),
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn mobile_clean_export_respects_zoom_strips_metadata_and_blocks_secrets() {
        let mut store = MobileOutlinerStore::new();
        let _ = store.handle_frame(
            OutlinerFrameRequest {
                vault_root: "/vault".to_owned(),
                action: OutlinerFrameAction::OpenPage,
                target: Some("pages/exp.md".to_owned()),
                query_expr: None,
                include_unlinked: false,
                depth: 1,
                limit: 16,
            },
            SurfaceKind::Mobile,
        );
        if let Some(p) = store.pages.get_mut("exp") {
            p.blocks = vec![
                "- **Root**".to_owned(),
                "  id:: 11111111-2222-3333-4444-555555555555".to_owned(),
                "  collapsed:: true".to_owned(),
                "  - Child".to_owned(),
                "- Sibling".to_owned(),
            ];
        }
        assert!(store.zoom_block(Some(0)).is_ok());
        let exported = store
            .export_page_clean("exp", true)
            .unwrap_or_else(|e| panic!("mobile export: {e}"));
        assert!(exported.contains("- Root\n"));
        assert!(exported.contains("  - Child\n"));
        assert!(!exported.contains("id::"));
        assert!(!exported.contains("Sibling"));

        if let Some(p) = store.pages.get_mut("exp") {
            p.blocks
                .insert(1, "  - ghp_123456789012345678901234567890123456".to_owned());
        }
        assert!(store.export_page_clean("exp", false).is_err());
    }

    #[test]
    fn mobile_transclusions_resolve_refs_embeds_cycles_and_redact_secrets() {
        let mut store = MobileOutlinerStore::new();
        for rel in [
            "pages/host.md",
            "pages/tgt.md",
            "pages/cyc.md",
            "pages/sec.md",
        ] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        if let Some(p) = store.pages.get_mut("tgt") {
            p.page_properties
                .insert("alias".to_owned(), "m-alias".to_owned());
            p.blocks = vec![
                "- MobileShared".to_owned(),
                "  id:: m-1".to_owned(),
                "  - MobileChild".to_owned(),
            ];
        }
        if let Some(p) = store.pages.get_mut("cyc") {
            p.blocks = vec!["- Loop ((m-cyc))".to_owned(), "  id:: m-cyc".to_owned()];
        }
        if let Some(p) = store.pages.get_mut("sec") {
            p.blocks = vec![
                "- ghp_123456789012345678901234567890123456".to_owned(),
                "  id:: m-sec".to_owned(),
            ];
        }
        if let Some(p) = store.pages.get_mut("host") {
            p.blocks = vec![
                "- Ref ((m-1))".to_owned(),
                "- Emb {{embed ((m-1))}}".to_owned(),
                "- Page {{embed [[m-alias]]}}".to_owned(),
                "- Cyc ((m-cyc))".to_owned(),
                "- Sec ((m-sec))".to_owned(),
            ];
        }
        let res = store
            .resolve_transclusions("host", 4)
            .unwrap_or_else(|e| panic!("mobile transclude: {e}"));
        assert_eq!(res.get("((m-1))").map(String::as_str), Some("MobileShared"));
        assert!(
            res.get("embed:((m-1))")
                .is_some_and(|s| s.contains("MobileShared") && s.contains("MobileChild"))
        );
        assert!(
            res.get("[[m-alias]]")
                .is_some_and(|s| s.contains("MobileShared"))
        );
        assert!(
            res.get("((m-cyc))")
                .is_some_and(|s| s.contains("Cycle or depth limit"))
        );
        assert_eq!(
            res.get("((m-sec))").map(String::as_str),
            Some("[Secret content redacted]")
        );
    }

    #[test]
    fn mobile_query_table_filters_sorts_extracts_priority_and_redacts_secrets() {
        let mut store = MobileOutlinerStore::new();
        for rel in ["pages/zeta.md", "pages/alpha.md"] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        if let Some(p) = store.pages.get_mut("zeta") {
            p.blocks = vec![
                "- TODO [#C] Low item".to_owned(),
                "- TODO [#B] ghp_123456789012345678901234567890123456".to_owned(),
            ];
        }
        if let Some(p) = store.pages.get_mut("alpha") {
            p.blocks = vec!["- TODO [#A] High item".to_owned()];
        }
        assert!(
            store
                .query_table(":view (fn [x] x)", None, false, None)
                .is_err()
        );
        let tbl = store
            .query_table(
                "(task TODO)",
                Some("priority"),
                false,
                Some(&["page", "priority", "block"]),
            )
            .unwrap_or_else(|e| panic!("mobile query table: {e}"));
        assert_eq!(tbl.columns, vec!["page", "priority", "block"]);
        assert_eq!(tbl.rows.len(), 3);
        assert_eq!(tbl.rows[0].page, "alpha");
        assert_eq!(tbl.rows[0].priority, "[#A]");
        assert_eq!(tbl.rows[1].block, "[Secret content redacted]");
        assert!(!tbl.rows[1].block.contains("ghp_"));
        assert_eq!(tbl.rows[2].priority, "[#C]");
    }

    #[test]
    fn mobile_alias_navigation_and_unlinked_mentions_skip_secrets_and_links() {
        let mut store = MobileOutlinerStore::new();
        for rel in ["pages/canon.md", "pages/note.md", "pages/sec.md"] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        if let Some(p) = store.pages.get_mut("canon") {
            p.page_properties
                .insert("alias".to_owned(), "mob-alias".to_owned());
            p.blocks = vec!["- Canonical".to_owned()];
        }
        if let Some(p) = store.pages.get_mut("note") {
            p.blocks = vec![
                "- Mention mob-alias here".to_owned(),
                "- Skip `mob-alias` and [[mob-alias]]".to_owned(),
            ];
        }
        if let Some(p) = store.pages.get_mut("sec") {
            p.blocks = vec!["- mob-alias ghp_123456789012345678901234567890123456".to_owned()];
        }
        let opened = store
            .handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some("pages/mob-alias.md".to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            )
            .unwrap_or_else(|e| panic!("mobile open alias: {e}"));
        assert_eq!(opened.active_slug.as_deref(), Some("canon"));
        assert_eq!(
            store.resolve_alias_slug("MOB-ALIAS").as_deref(),
            Some("canon")
        );
        let hits = store.find_unlinked_alias_mentions("canon");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "note");
        assert_eq!(hits[0].1, 0);
        assert_eq!(hits[0].2, "mob-alias");
    }

    #[test]
    fn mobile_namespace_breadcrumbs_children_and_parent_navigation_work() {
        let mut store = MobileOutlinerStore::new();
        for rel in [
            "pages/arch.md",
            "pages/arch___net.md",
            "pages/arch___net___tls.md",
            "journals/2027_01_01.md",
        ] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        let crumbs = store.namespace_breadcrumbs("arch___net___tls");
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[0].label, "arch");
        assert_eq!(crumbs[1].full_slug, "arch/net");
        assert_eq!(crumbs[2].full_slug, "arch/net/tls");
        let children = store.namespace_children("arch");
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].slug, "arch/net");
        assert!(children[0].direct_child);
        assert_eq!(children[1].slug, "arch/net/tls");
        assert!(!children[1].direct_child);
        assert_eq!(store.open_namespace_parent().as_deref(), None);
        store.active_slug = Some("arch/net/tls".to_owned());
        assert_eq!(store.open_namespace_parent().as_deref(), Some("arch/net"));
        assert_eq!(store.open_namespace_parent().as_deref(), Some("arch"));
        assert_eq!(store.open_namespace_parent().as_deref(), None);
    }

    #[test]
    fn mobile_outliner_history_recent_and_slash_commands_work() {
        let mut store = MobileOutlinerStore::new();
        for rel in ["pages/one.md", "pages/two.md", "pages/three.md"] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
        }
        assert_eq!(
            store.recent_pages().first().map(String::as_str),
            Some("three")
        );
        assert_eq!(store.go_back().as_deref(), Some("two"));
        assert_eq!(store.go_back().as_deref(), Some("one"));
        assert_eq!(store.go_back().as_deref(), None);
        assert_eq!(store.go_forward().as_deref(), Some("two"));
        let all_cmds = MobileOutlinerStore::matching_mobile_slash_commands("");
        assert!(all_cmds.len() >= 16);
        let sched = MobileOutlinerStore::matching_mobile_slash_commands("sched");
        assert_eq!(sched.first().map(|c| c.0), Some("scheduled"));
    }

    #[test]
    fn mobile_all_pages_catalog_fold_state_and_wikilink_suggestions_work() {
        let mut store = MobileOutlinerStore::new();
        for (rel, seed) in [
            ("pages/zeta.md", "Root block"),
            ("pages/alpha.md", "Alpha block"),
            ("pages/beta_alpha.md", "Beta block"),
        ] {
            let _ = store.handle_frame(
                OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: OutlinerFrameAction::OpenPage,
                    target: Some(rel.to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
                SurfaceKind::Mobile,
            );
            let slug = rel
                .trim_start_matches("pages/")
                .trim_end_matches(".md")
                .to_owned();
            if let Some(page) = store.pages.get_mut(&slug) {
                page.blocks.push(format!("- {seed}"));
            }
        }
        store
            .insert_block("zeta", 0, true, "Child block")
            .unwrap_or_else(|e| panic!("insert: {e}"));
        assert!(store.toggle_favorite("zeta"));

        assert!(store.collapse_block("zeta", 0));
        assert!(store.is_block_collapsed("zeta", 0));
        assert!(!store.is_block_collapsed("zeta", 1));
        assert!(store.expand_block("zeta", 0));
        assert!(!store.is_block_collapsed("zeta", 0));
        assert_eq!(store.collapse_all("zeta"), 2);
        assert!(store.is_block_collapsed("zeta", 0));
        assert!(store.is_block_collapsed("zeta", 1));
        store.expand_all("zeta");
        assert!(!store.is_block_collapsed("zeta", 0));

        let all = store.all_pages_catalog("", false);
        assert_eq!(all.first().map(|e| e.0.as_str()), Some("zeta"));
        assert!(all[0].3);
        let favs = store.all_pages_catalog("", true);
        assert_eq!(favs.len(), 1);
        assert_eq!(favs[0].0, "zeta");
        let filt = store.all_pages_catalog("alp", false);
        assert_eq!(filt.len(), 2);

        let sugg = store.wikilink_suggestions("alpha", 8);
        assert_eq!(sugg.first().map(String::as_str), Some("alpha"));
        assert!(sugg.iter().any(|s| s == "beta_alpha"));
    }

    #[test]
    fn mobile_tag_block_ref_suggestions_and_journals_stream_work() {
        let mut store = MobileOutlinerStore::new();
        let tok = format!("{}{}", "sk_live_", "123456789012345678901234567890");
        for (rel, blocks) in [
            (
                "journals/2027_01_01.md",
                vec!["- Earlier #rust #logseq".to_owned()],
            ),
            (
                "journals/2027_01_03.md",
                vec![format!(
                    "- Secret {tok}\n  id:: ffffffff-1111-4111-8111-ffffffffffff"
                )],
            ),
            (
                "pages/guide.md",
                vec![
                    "- Guide note #rust-lang\n  id:: abcdef12-1111-4111-8111-abcdef123456"
                        .to_owned(),
                ],
            ),
        ] {
            let slug = rel
                .rsplit('/')
                .next()
                .unwrap_or(rel)
                .trim_end_matches(".md")
                .to_owned();
            let mut page = MobileOutlinerPage::new(rel.to_owned());
            page.blocks = blocks;
            page.rebuild_links();
            store.pages.insert(slug, page);
        }
        assert!(store.toggle_favorite("rust"));

        let tags = store.tag_suggestions("rust", 8);
        assert_eq!(tags.first().map(String::as_str), Some("rust"));
        assert!(tags.iter().any(|t| t == "rust-lang"));

        let refs = store.block_ref_suggestions("abc", 8);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].0, "abcdef12-1111-4111-8111-abcdef123456");
        assert_eq!(refs[0].1, "guide");

        let sec_refs = store.block_ref_suggestions("ffff", 8);
        assert_eq!(sec_refs.len(), 1);
        assert_eq!(sec_refs[0].2, "[redacted secret]");
        assert!(store.block_ref_suggestions("sk_live", 8).is_empty());

        let stream = store.journals_stream(7);
        assert_eq!(stream.len(), 2);
        assert_eq!(stream[0].1, "journals/2027_01_03.md");
        assert_eq!(stream[1].1, "journals/2027_01_01.md");
    }

    #[test]
    fn mobile_backlinks_and_inline_markup_wrapping_work() {
        let mut store = MobileOutlinerStore::new();
        let tok = format!("{}{}", "sk_live_", "123456789012345678901234567890");
        for (slug, rel, blocks) in [
            ("alpha", "pages/alpha.md", vec!["- hello world".to_owned()]),
            (
                "beta",
                "pages/beta.md",
                vec![
                    "- Links [[alpha]]".to_owned(),
                    "- Mentions alpha plainly".to_owned(),
                ],
            ),
            (
                "gamma",
                "pages/gamma.md",
                vec![format!("- Secret {tok} [[alpha]]")],
            ),
        ] {
            let mut page = MobileOutlinerPage::new(rel.to_owned());
            page.blocks = blocks;
            page.rebuild_links();
            store.pages.insert(slug.to_owned(), page);
        }

        let linked_only = store.backlinks_for("alpha", false);
        assert_eq!(linked_only.len(), 2);
        assert!(linked_only.iter().all(|h| h.3));
        assert_eq!(
            linked_only
                .iter()
                .find(|h| h.0 == "gamma")
                .map(|h| h.4.as_str()),
            Some("[redacted secret]")
        );

        let all = store.backlinks_for("alpha", true);
        assert_eq!(all.len(), 3);
        assert!(all.iter().any(|h| !h.3 && h.0 == "beta"));

        let wrapped = store
            .wrap_block_inline_markup("alpha", 0, 2, 7, "**", "**")
            .unwrap_or_else(|e| panic!("wrap: {e}"));
        assert_eq!(wrapped, "- **hello** world");
        assert!(
            store
                .wrap_block_inline_markup("alpha", 0, 7, 2, "*", "*")
                .is_err()
        );
    }
}
