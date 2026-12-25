//! Shared-base per-worktree delta overlays and skeleton-first reads (`V-IDX-11`).

use crate::store::{SqliteSearchIndex, is_bidi_override};
#[cfg(unix)]
use crate::store::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};
use crate::types::{
    IndexError, MAX_INDEX_BLOB_BYTES, MAX_SEARCH_LIMIT, RRF_K, SKELETON_LINE_THRESHOLD, SearchHit,
    SearchIndex, SkeletonReadResult,
};
use srx_proto::{Oid, TrustRank};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_SKELETON_LINES: usize = 200;
/// Maximum concurrent worktree overlays held in [`WorktreeOverlayManager`].
pub const MAX_ACTIVE_WORKTREES: usize = 64;
/// Maximum overlay files stored for one worktree.
pub const MAX_OVERLAY_FILES_PER_WORKTREE: usize = 1_024;
/// Maximum byte size read from a root `.gitignore` file (`64 KiB`).
pub const MAX_GITIGNORE_BYTES: u64 = 64 * 1024;
/// Maximum rules parsed from a root `.gitignore` file.
pub const MAX_GITIGNORE_RULES: usize = 512;
const MAX_OVERLAY_ID_BYTES: usize = 256;
const MAX_GITIGNORE_LINE_BYTES: usize = 4_096;

fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn normalize_rel_path(rel_path: &str) -> String {
    let slash = rel_path.replace('\\', "/");
    let mut trimmed = slash.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_owned()
}

/// Returns `true` when `rel_path` targets VCS metadata, build artifacts, or credential files.
pub fn is_excluded_index_path(rel_path: &str) -> bool {
    if rel_path
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return true;
    }
    let normalized = normalize_rel_path(rel_path);
    for raw_seg in normalized.split('/') {
        let seg = raw_seg.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        if matches!(
            seg.as_str(),
            ".git"
                | ".srx"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".gemini"
                | ".kube"
                | ".docker"
                | ".azure"
                | "target"
                | "node_modules"
                | ".env"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "_netrc"
                | ".pgpass"
                | ".git-credentials"
                | ".my.cnf"
                | ".vault-token"
                | ".htpasswd"
                | ".pip.conf"
                | ".mcp.json"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "authorized_keys"
                | "credentials"
                | "credentials.json"
                | "master.key"
                | "terraform.tfstate"
                | "shadow"
                | "secrets"
        ) || seg.starts_with(".env.")
            || seg.starts_with("secrets.")
            || seg.ends_with(".env")
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p8")
            || seg.ends_with(".jwk")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg.ends_with(".jks")
            || seg.ends_with(".keystore")
            || seg.ends_with(".kdbx")
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
struct GitignoreRule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Bounded pure-Rust matcher for root `.gitignore` rules and mandatory index exclusions.
#[derive(Debug, Default, Clone)]
pub struct GitignoreMatcher {
    rules: Vec<GitignoreRule>,
}

impl GitignoreMatcher {
    /// Parses up to [`MAX_GITIGNORE_RULES`] rules from `.gitignore` content.
    pub fn from_gitignore_str(content: &str) -> Self {
        let mut rules = Vec::new();
        for raw_line in content.lines() {
            if rules.len() >= MAX_GITIGNORE_RULES {
                break;
            }
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty()
                || line.starts_with('#')
                || line.len() > MAX_GITIGNORE_LINE_BYTES
                || line
                    .chars()
                    .any(|c| c.is_control() || is_invisible_format(c))
            {
                continue;
            }
            let (negated, mut pat) = if let Some(rest) = line.strip_prefix('!') {
                (true, rest)
            } else if let Some(rest) = line.strip_prefix("\\#") {
                (false, rest)
            } else if let Some(rest) = line.strip_prefix("\\!") {
                (false, rest)
            } else {
                (false, line)
            };
            pat = pat.trim_end();
            if pat.is_empty() {
                continue;
            }
            let dir_only = pat.ends_with('/');
            if dir_only {
                pat = pat.trim_end_matches('/');
            }
            let anchored = pat.starts_with('/') || pat.contains('/');
            let pat = pat.trim_start_matches('/').to_owned();
            if pat.is_empty() {
                continue;
            }
            rules.push(GitignoreRule {
                pattern: pat,
                negated,
                dir_only,
                anchored,
            });
        }
        Self { rules }
    }

    /// Loads `workspace/.gitignore` if it is a regular non-symlink file within [`MAX_GITIGNORE_BYTES`].
    pub fn load_root_gitignore(workspace: &Path) -> Self {
        use std::io::Read;
        let path = workspace.join(".gitignore");
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return Self::default();
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_GITIGNORE_BYTES
        {
            return Self::default();
        }
        let file = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let Ok(f) = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
                    .open(&path)
                else {
                    return Self::default();
                };
                f
            }
            #[cfg(not(unix))]
            {
                let Ok(f) = std::fs::File::open(&path) else {
                    return Self::default();
                };
                f
            }
        };
        let Ok(open_meta) = file.metadata() else {
            return Self::default();
        };
        if !open_meta.file_type().is_file() || open_meta.len() > MAX_GITIGNORE_BYTES {
            return Self::default();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
                return Self::default();
            }
        }
        let mut buf = Vec::new();
        if file
            .take(MAX_GITIGNORE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
            || (buf.len() as u64) > MAX_GITIGNORE_BYTES
        {
            return Self::default();
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            return Self::default();
        };
        Self::from_gitignore_str(text)
    }

    /// Returns `true` when `rel_path` matches a mandatory exclusion or `.gitignore` rule.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        if is_excluded_index_path(rel_path) {
            return true;
        }
        let norm = normalize_rel_path(rel_path);
        let norm = norm.trim_end_matches('/');
        if norm.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            if rule_matches(rule, norm, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn rule_matches(rule: &GitignoreRule, norm_path: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        // Ignore files stored under an ignored directory path as well.
        return norm_path.rsplit_once('/').is_some_and(|(parent, _)| {
            path_or_ancestor_matches(&rule.pattern, parent, rule.anchored)
        });
    }
    if rule.anchored {
        if path_glob_match(&rule.pattern, norm_path) {
            return true;
        }
        let mut cur = norm_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if path_glob_match(&rule.pattern, parent) {
                return true;
            }
            cur = parent;
        }
        false
    } else {
        path_or_ancestor_matches(&rule.pattern, norm_path, false)
    }
}

fn path_or_ancestor_matches(pattern: &str, norm_path: &str, anchored: bool) -> bool {
    if anchored {
        if path_glob_match(pattern, norm_path) {
            return true;
        }
        let mut cur = norm_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if path_glob_match(pattern, parent) {
                return true;
            }
            cur = parent;
        }
        return false;
    }
    for seg in norm_path.split('/') {
        if segment_glob_match(pattern, seg) {
            return true;
        }
    }
    false
}

/// Iterative glob matcher over path strings supporting `*`, `**`, and `?` without backtracking blowup.
fn path_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = text.split('/').collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == "**" {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && segment_glob_match(p[pi], t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == "**" {
        pi += 1;
    }
    pi == p.len()
}

/// Iterative single-segment glob matcher supporting `*` and `?` in linear/bounded time.
fn segment_glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn validate_id(value: &str, field: &str) -> Result<(), IndexError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > MAX_OVERLAY_ID_BYTES
        || value
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
    {
        return Err(IndexError::InvalidInput(format!(
            "{field} must be 1..={MAX_OVERLAY_ID_BYTES} bytes and free of padding, control, or invisible characters"
        )));
    }
    Ok(())
}

fn validate_overlay_rel_path(rel_path: &str) -> Result<(), IndexError> {
    validate_id(rel_path, "rel_path")?;
    if rel_path.starts_with('/') || rel_path.contains('\\') || rel_path.contains(':') {
        return Err(IndexError::InvalidInput(
            "rel_path must be a relative path without backslashes, colons, or '..' traversal"
                .to_owned(),
        ));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with(' ')
            || seg.ends_with(' ')
            || seg.ends_with('.')
        {
            return Err(IndexError::InvalidInput(
                "rel_path contains empty, traversal, or trailing-dot/space segment".to_owned(),
            ));
        }
    }
    Ok(())
}

fn lock_err() -> IndexError {
    IndexError::Storage {
        detail: "worktree overlay lock poisoned".to_owned(),
    }
}

fn tokenize_lower(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn snippet_preview(body: &str, max_chars: usize) -> String {
    let mut out: String = body.chars().take(max_chars).collect();
    if body.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

/// Shares one base `SqliteSearchIndex` across concurrent worktrees with isolated delta overlays (`V-IDX-11`).
pub struct WorktreeOverlayManager {
    base_tree_oid: Oid,
    base: Arc<SqliteSearchIndex>,
    overlays: Mutex<BTreeMap<String, BTreeMap<String, Option<String>>>>,
}

impl WorktreeOverlayManager {
    /// Creates an overlay manager anchored to one immutable `base_tree_oid`.
    pub fn new(base_tree_oid: Oid, base: Arc<SqliteSearchIndex>) -> Self {
        Self {
            base_tree_oid,
            base,
            overlays: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns the shared base tree object identifier.
    pub const fn base_tree_oid(&self) -> Oid {
        self.base_tree_oid
    }

    /// Returns the count of active worktree overlays.
    pub fn active_worktrees(&self) -> usize {
        self.overlays.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Records a modified or added file strictly inside `worktree_id`.
    pub fn set_worktree_file(
        &self,
        worktree_id: &str,
        rel_path: &str,
        content: String,
    ) -> Result<(), IndexError> {
        validate_id(worktree_id, "worktree_id")?;
        validate_overlay_rel_path(rel_path)?;
        if is_excluded_index_path(rel_path) {
            return Err(IndexError::InvalidInput(
                "path excluded from index".to_owned(),
            ));
        }
        if content.len() > MAX_INDEX_BLOB_BYTES {
            return Err(IndexError::InvalidInput(format!(
                "overlay blob exceeds {MAX_INDEX_BLOB_BYTES} bytes"
            )));
        }
        let mut guard = self.overlays.lock().map_err(|_| lock_err())?;
        if !guard.contains_key(worktree_id) && guard.len() >= MAX_ACTIVE_WORKTREES {
            return Err(IndexError::InvalidInput(
                "active worktree overlay cap reached".to_owned(),
            ));
        }
        let entry = guard.entry(worktree_id.to_owned()).or_default();
        if !entry.contains_key(rel_path) && entry.len() >= MAX_OVERLAY_FILES_PER_WORKTREE {
            return Err(IndexError::InvalidInput(
                "worktree overlay file cap reached".to_owned(),
            ));
        }
        entry.insert(rel_path.to_owned(), Some(content));
        Ok(())
    }

    /// Records a tombstone hiding `rel_path` from the shared base strictly inside `worktree_id`.
    pub fn delete_worktree_file(
        &self,
        worktree_id: &str,
        rel_path: &str,
    ) -> Result<(), IndexError> {
        validate_id(worktree_id, "worktree_id")?;
        validate_overlay_rel_path(rel_path)?;
        let mut guard = self.overlays.lock().map_err(|_| lock_err())?;
        if !guard.contains_key(worktree_id) && guard.len() >= MAX_ACTIVE_WORKTREES {
            return Err(IndexError::InvalidInput(
                "active worktree overlay cap reached".to_owned(),
            ));
        }
        let entry = guard.entry(worktree_id.to_owned()).or_default();
        if !entry.contains_key(rel_path) && entry.len() >= MAX_OVERLAY_FILES_PER_WORKTREE {
            return Err(IndexError::InvalidInput(
                "worktree overlay file cap reached".to_owned(),
            ));
        }
        entry.insert(rel_path.to_owned(), None);
        Ok(())
    }

    /// Removes all overlay state for `worktree_id`.
    pub fn drop_worktree(&self, worktree_id: &str) -> Result<(), IndexError> {
        validate_id(worktree_id, "worktree_id")?;
        let mut guard = self.overlays.lock().map_err(|_| lock_err())?;
        guard.remove(worktree_id);
        Ok(())
    }

    /// Searches the shared base merged strictly with `worktree_id`'s overlay (zero cross-branch taint).
    pub async fn search_worktree(
        &self,
        worktree_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>, IndexError> {
        validate_id(worktree_id, "worktree_id")?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped_limit = limit.min(MAX_SEARCH_LIMIT);

        // Clone only this worktree's overlay and drop the mutex before any `.await`.
        let overlay = {
            let guard = self.overlays.lock().map_err(|_| lock_err())?;
            guard.get(worktree_id).cloned().unwrap_or_default()
        };

        let base_hits = self
            .base
            .search_rrf(query, capped_limit.saturating_add(overlay.len()), 0.0)
            .await?;

        let mut merged: Vec<SearchHit> = base_hits
            .into_iter()
            .filter(|hit| !overlay.contains_key(&hit.file_id))
            .collect();

        let query_tokens = tokenize_lower(query);
        if !query_tokens.is_empty() {
            for (rel_path, entry) in overlay {
                let Some(body) = entry else {
                    continue;
                };
                let body_tokens = tokenize_lower(&body);
                let matched_tokens = query_tokens
                    .iter()
                    .filter(|tok| body_tokens.contains(*tok))
                    .count();
                if matched_tokens > 0 {
                    let score = 1.0_f32 / (RRF_K + 1.0_f32) + matched_tokens as f32 * 0.01_f32;
                    let line_end = u32::try_from(body.lines().count().max(1)).unwrap_or(u32::MAX);
                    merged.push(SearchHit {
                        file_id: rel_path,
                        symbol_id: None,
                        line_start: 1,
                        line_end,
                        snippet: snippet_preview(&body, 160),
                        rrf_score: score,
                        trust_rank: TrustRank::RepoUnverified,
                    });
                }
            }
        }

        merged.sort_by(|a, b| {
            b.rrf_score
                .total_cmp(&a.rrf_score)
                .then_with(|| a.file_id.cmp(&b.file_id))
        });
        merged.truncate(capped_limit);
        Ok(merged)
    }
}

fn is_structural_line(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "pub ",
        "fn ",
        "async fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "mod ",
        "type ",
        "const ",
        "use ",
        "class ",
        "def ",
        "export ",
        "function ",
        "interface ",
        "# ",
        "## ",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Returns full content for short files or explicit `line_range`, and a structural skeleton otherwise (`V-IDX-11`).
pub fn read_file_skeleton_first(
    rel_path: &str,
    content: &str,
    line_range: Option<(u32, u32)>,
) -> SkeletonReadResult {
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    if let Some((start, end)) = line_range {
        if start == 0 || end < start || total_lines == 0 {
            return SkeletonReadResult {
                content: String::new(),
                is_skeleton: false,
                total_lines,
            };
        }
        let s_idx = usize::try_from(start - 1)
            .unwrap_or(total_lines)
            .min(total_lines);
        let e_idx = usize::try_from(end).unwrap_or(total_lines).min(total_lines);
        let sliced = if s_idx < e_idx {
            lines[s_idx..e_idx].join("\n")
        } else {
            String::new()
        };
        return SkeletonReadResult {
            content: sliced,
            is_skeleton: false,
            total_lines,
        };
    }

    if total_lines <= SKELETON_LINE_THRESHOLD {
        return SkeletonReadResult {
            content: content.to_owned(),
            is_skeleton: false,
            total_lines,
        };
    }

    let mut out = vec![format!(
        "// skeleton ({rel_path}, {total_lines} lines; pass line_range for full body)"
    )];
    let mut kept = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if is_structural_line(trimmed) {
            out.push(format!("L{}: {trimmed}", idx.saturating_add(1)));
            kept = kept.saturating_add(1);
            if kept >= MAX_SKELETON_LINES {
                break;
            }
        }
    }
    SkeletonReadResult {
        content: out.join("\n"),
        is_skeleton: true,
        total_lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_index_path_blocks_invisibles_and_trailing_dots_or_spaces() {
        for blocked in [
            ".env.",
            ".env ",
            "keys/secret.pem.",
            "src/.env\u{200B}",
            "src/.git\u{E0001}/config",
            "src/main\u{202E}.rs",
        ] {
            assert!(
                is_excluded_index_path(blocked),
                "expected excluded: {blocked}"
            );
        }
        assert!(!is_excluded_index_path("src/main.rs"));
    }

    #[test]
    fn overlay_validators_reject_padding_invisibles_and_bad_segments() {
        assert!(validate_id(" wt-1", "worktree_id").is_err());
        assert!(validate_id("wt\u{E0001}", "worktree_id").is_err());
        assert!(validate_overlay_rel_path("src/lib.rs").is_ok());
        for bad in [
            "src//lib.rs",
            "./src/lib.rs",
            "C:src/lib.rs",
            "src/lib.rs.",
            "src/ lib.rs",
            "src/lib\u{200B}.rs",
        ] {
            assert!(
                validate_overlay_rel_path(bad).is_err(),
                "expected reject: {bad}"
            );
        }
    }
}
