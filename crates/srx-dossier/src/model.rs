use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const RESEARCH_START: &str = "<!-- srx:research:start -->";
pub const RESEARCH_END: &str = "<!-- srx:research:end -->";
pub const CACHE_REL_PATH: &str = ".srx/dossier-cache.json";
/// Maximum byte length permitted when loading `dossier-cache.json` (`16 MiB`).
pub const MAX_CACHE_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn sanitize_snapshot_token(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !crate::refresh::is_bidi_or_invisible(*c)
                && !matches!(c, '`' | '<' | '>' | '|' | '\r' | '\n')
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_len {
        trimmed.to_owned()
    } else {
        let mut end = max_len;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_owned()
    }
}

/// Canonical Wave-1 Tier-1 priority slugs (30 rivals/foundations + 3 local checkouts).
pub const TIER1_SLUGS: &[&str] = &[
    // Local workspace checkouts
    "opencode",
    "orca",
    "rscode",
    // Batch A: Track 1 Terminals & Multiplexers
    "warp",
    "ghostty",
    "zellij",
    "wezterm",
    "alacritty",
    "rex",
    // Batch B: Track 2 Orchestrators & Worktrees
    "hermes-agent",
    "conductor",
    "vibe-kanban",
    "gas-town-beads",
    "superset-paradev",
    "velaterm",
    // Batch C: Track 3 Editors & IDEs
    "zed",
    "cursor",
    "windsurf",
    "google-antigravity",
    "kiro",
    "cline",
    // Batch D: Track 4 Coding CLI Agents
    "claude-code",
    "codex-cli",
    "goose",
    "aider",
    "gemini-cli",
    // Batch E: Core VCS, Sandbox, Policy, Collab & Protocols
    "jujutsu",
    "gitbutler",
    "firecracker",
    "cedar-policy",
    "iroh",
    "mcp",
    "acp",
];

pub const REQUIRED_SURFACES: &[&str] = &[
    "CLI",
    "TUI",
    "Desktop GUI",
    "IDE",
    "Web",
    "Mobile",
    "Tablet",
    "TV",
];

pub const BANNED_STE_TERMS: &[&str] = &[
    "utilize",
    "leverage",
    "ensure",
    "facilitate",
    "commence",
    "demonstrate",
    "in order to",
    "prior to",
    "subsequent to",
];

pub fn is_tier1_slug(slug: &str) -> bool {
    TIER1_SLUGS.contains(&slug)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepthGrade {
    Deep,
    Moderate,
    Shallow,
    Stub,
}

impl DepthGrade {
    pub fn from_score(score: u32) -> Self {
        match score {
            80..=u32::MAX => Self::Deep,
            55..=79 => Self::Moderate,
            35..=54 => Self::Shallow,
            _ => Self::Stub,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deep => "Deep",
            Self::Moderate => "Moderate",
            Self::Shallow => "Shallow",
            Self::Stub => "Stub",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthBreakdown {
    pub primary_sources: u32,
    pub verified_facts: u32,
    pub surface_audit: u32,
    pub technical_depth: u32,
    pub empirical_metrics: u32,
    pub security_and_pains: u32,
    pub sharbh_mapping: u32,
    pub visual_and_ste100: u32,
    pub strategic_frameworks: u32,
}

impl DepthBreakdown {
    pub fn total(&self) -> u32 {
        self.primary_sources
            + self.verified_facts
            + self.surface_audit
            + self.technical_depth
            + self.empirical_metrics
            + self.security_and_pains
            + self.sharbh_mapping
            + self.visual_and_ste100
            + self.strategic_frameworks
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DossierAudit {
    pub slug: String,
    pub path: String,
    pub title: String,
    pub verdict: String,
    pub license: String,
    pub track: String,
    pub lines: usize,
    pub is_cluster: bool,
    pub is_tier1: bool,
    pub has_research_block: bool,
    pub has_surface_table: bool,
    pub has_primary_sources_section: bool,
    pub has_mermaid: bool,
    pub has_release_notes: bool,
    pub has_settings_schema: bool,
    pub has_workflow_analysis: bool,
    pub has_swot: bool,
    pub has_stride: bool,
    pub has_competitive_tco: bool,
    pub has_jtbd_switching: bool,
    pub has_fmea: bool,
    pub has_gtm_strategy: bool,
    pub url_count: usize,
    pub upstream_repo: Option<String>,
    pub breakdown: DepthBreakdown,
    pub score: u32,
    pub grade: DepthGrade,
    pub issues: Vec<String>,
}

impl DossierAudit {
    pub fn is_build_grade(&self) -> bool {
        self.score >= 85
            && self.has_release_notes
            && self.has_settings_schema
            && self.has_workflow_analysis
    }

    pub fn framework_count(&self) -> usize {
        [
            self.has_swot,
            self.has_stride,
            self.has_competitive_tco,
            self.has_jtbd_switching,
            self.has_fmea,
            self.has_gtm_strategy,
        ]
        .into_iter()
        .filter(|flag| *flag)
        .count()
    }

    pub fn missing_framework_labels(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.has_swot {
            missing.push("SWOT");
        }
        if !self.has_stride {
            missing.push("STRIDE");
        }
        if !self.has_competitive_tco {
            missing.push("TCO");
        }
        if !self.has_jtbd_switching {
            missing.push("JTBD");
        }
        if !self.has_fmea {
            missing.push("FMEA");
        }
        if !self.has_gtm_strategy {
            missing.push("GTM");
        }
        missing
    }

    pub fn is_strategic_grade(&self) -> bool {
        self.is_build_grade()
            && self.has_swot
            && self.has_stride
            && self.has_competitive_tco
            && self.has_jtbd_switching
            && self.has_fmea
            && self.has_gtm_strategy
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResearchFacts {
    pub slug: String,
    pub upstream_url: String,
    pub upstream_repo: Option<String>,
    pub spdx_license: Option<String>,
    pub latest_release: Option<String>,
    pub default_branch: Option<String>,
    pub latest_commit: Option<String>,
    pub stars: Option<u64>,
    pub open_issues: Option<u64>,
    pub archived: bool,
    pub pushed_at: Option<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub last_verified: String,
    pub method: String,
    pub etag: Option<String>,
    pub release_etag: Option<String>,
}

impl ResearchFacts {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("slug", JsonValue::String(self.slug.clone()));
        obj.set("upstream_url", JsonValue::String(self.upstream_url.clone()));
        obj.set(
            "upstream_repo",
            JsonValue::opt_string(self.upstream_repo.as_deref()),
        );
        obj.set(
            "spdx_license",
            JsonValue::opt_string(self.spdx_license.as_deref()),
        );
        obj.set(
            "latest_release",
            JsonValue::opt_string(self.latest_release.as_deref()),
        );
        obj.set(
            "default_branch",
            JsonValue::opt_string(self.default_branch.as_deref()),
        );
        obj.set(
            "latest_commit",
            JsonValue::opt_string(self.latest_commit.as_deref()),
        );
        match self.stars {
            Some(n) => obj.set("stars", JsonValue::Int(n as i64)),
            None => obj.set("stars", JsonValue::Null),
        }
        match self.open_issues {
            Some(n) => obj.set("open_issues", JsonValue::Int(n as i64)),
            None => obj.set("open_issues", JsonValue::Null),
        }
        obj.set("archived", JsonValue::Bool(self.archived));
        obj.set(
            "pushed_at",
            JsonValue::opt_string(self.pushed_at.as_deref()),
        );
        obj.set(
            "description",
            JsonValue::opt_string(self.description.as_deref()),
        );
        obj.set("homepage", JsonValue::opt_string(self.homepage.as_deref()));
        obj.set(
            "last_verified",
            JsonValue::String(self.last_verified.clone()),
        );
        obj.set("method", JsonValue::String(self.method.clone()));
        obj.set("etag", JsonValue::opt_string(self.etag.as_deref()));
        obj.set(
            "release_etag",
            JsonValue::opt_string(self.release_etag.as_deref()),
        );
        obj
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let slug = v.get_opt_str("slug")?;
        let upstream_url = v.get_opt_str("upstream_url")?;
        let last_verified = v.get_opt_str("last_verified")?;
        let method = v
            .get_opt_str("method")
            .unwrap_or_else(|| "github-api".to_owned());
        Some(Self {
            slug,
            upstream_url,
            upstream_repo: v.get_opt_str("upstream_repo"),
            spdx_license: v.get_opt_str("spdx_license"),
            latest_release: v.get_opt_str("latest_release"),
            default_branch: v.get_opt_str("default_branch"),
            latest_commit: v.get_opt_str("latest_commit"),
            stars: v.get_u64("stars"),
            open_issues: v.get_u64("open_issues"),
            archived: v.get_bool("archived").unwrap_or(false),
            pushed_at: v.get_opt_str("pushed_at"),
            description: v.get_opt_str("description"),
            homepage: v.get_opt_str("homepage"),
            last_verified,
            method,
            etag: v.get_opt_str("etag"),
            release_etag: v.get_opt_str("release_etag"),
        })
    }

    /// Render the guarded `<!-- srx:research:start -->` block for top metadata.
    pub fn render_block(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(repo) = &self.upstream_repo {
            parts.push(format!("repo `{}`", sanitize_snapshot_token(repo, 128)));
        }
        if let Some(spdx) = &self.spdx_license {
            parts.push(format!("SPDX `{}`", sanitize_snapshot_token(spdx, 64)));
        }
        if let Some(rel) = &self.latest_release {
            parts.push(format!("release `{}`", sanitize_snapshot_token(rel, 64)));
        } else if let Some(sha) = &self.latest_commit {
            let clean_sha = sanitize_snapshot_token(sha, 64);
            let short = if clean_sha.len() > 10 {
                &clean_sha[..10]
            } else {
                &clean_sha
            };
            parts.push(format!("commit `{short}`"));
        }
        if let Some(stars) = self.stars {
            parts.push(format!("stars `{}`", format_commas(stars)));
        }
        if let Some(pushed) = &self.pushed_at {
            let day = pushed.split('T').next().unwrap_or(pushed);
            parts.push(format!("pushed `{}`", sanitize_snapshot_token(day, 32)));
        }
        if self.archived {
            parts.push("status `ARCHIVED`".to_owned());
        }
        parts.push(format!(
            "verified `{}` (`{}`)",
            sanitize_snapshot_token(&self.last_verified, 32),
            sanitize_snapshot_token(&self.method, 32)
        ));
        format!(
            "{RESEARCH_START}\n* **Verified Snapshot:** {}\n{RESEARCH_END}",
            parts.join(" | ")
        )
    }
}

pub fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[derive(Debug, Default, Clone)]
pub struct DossierCache {
    pub repos: BTreeMap<String, ResearchFacts>,
    pub discover_etags: BTreeMap<String, String>,
}

impl DossierCache {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = crate::refresh::read_regular_utf8_capped(path, MAX_CACHE_FILE_BYTES) else {
            return Self::default();
        };
        let Ok(val) = JsonValue::parse(&raw) else {
            return Self::default();
        };
        let mut cache = Self::default();
        if let Some(entries) = val.get_object("repos") {
            for (key, item) in entries {
                if let Some(facts) = ResearchFacts::from_json(item) {
                    cache.repos.insert(key.clone(), facts);
                }
            }
        }
        if let Some(entries) = val.get_object("discover_etags") {
            for (key, item) in entries {
                if let JsonValue::String(s) = item {
                    cache.discover_etags.insert(key.clone(), s.clone());
                }
            }
        }
        cache
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(pm) = fs::symlink_metadata(parent)
                && (pm.file_type().is_symlink() || !pm.file_type().is_dir())
            {
                return Err(format!(
                    "refusing symlink or non-directory cache parent {}",
                    parent.display()
                ));
            }
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let mut root = JsonValue::empty_object();
        root.set("schema_version", JsonValue::Int(1));
        let mut repos_obj = JsonValue::empty_object();
        for (k, v) in &self.repos {
            repos_obj.set(k, v.to_json());
        }
        root.set("repos", repos_obj);
        let mut etags_obj = JsonValue::empty_object();
        for (k, v) in &self.discover_etags {
            etags_obj.set(k, JsonValue::String(v.clone()));
        }
        root.set("discover_etags", etags_obj);
        crate::refresh::write_regular_atomic(path, &root.to_pretty_string(), true)
    }
}

/// Pure-Rust UTC ISO date (`YYYY-MM-DD`) without shelling out.
pub fn today_iso_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Extract canonical `owner/repo` pair from a GitHub URL or source line.
pub fn extract_github_repo(text: &str) -> Option<String> {
    for needle in [
        "https://github.com/",
        "http://github.com/",
        "git@github.com:",
        "github.com/",
    ] {
        let mut rest = text;
        while let Some(idx) = rest.find(needle) {
            let after = &rest[idx + needle.len()..];
            // Skip subdomain URLs such as `docs.github.com/en/copilot`
            if needle == "github.com/" && idx > 0 {
                let prev = rest.as_bytes()[idx - 1];
                if prev == b'.' {
                    rest = after;
                    continue;
                }
            }
            let candidate: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
                .collect();
            let mut parts = candidate.splitn(3, '/');
            if let (Some(owner), Some(repo_raw)) = (parts.next(), parts.next()) {
                let repo = repo_raw
                    .trim_end_matches(['.', ','])
                    .trim_end_matches(".git");
                if is_valid_github_url_pair(owner, repo) {
                    return Some(format!("{owner}/{repo}"));
                }
            }
            rest = after;
        }
    }
    None
}

pub fn extract_header_upstream_repo(lines: &[&str]) -> Option<String> {
    // Pass 1: explicit github.com URL in top 22 lines.
    for line in lines.iter().take(22) {
        if let Some(repo) = extract_github_repo(line) {
            return Some(repo);
        }
    }
    // Pass 2: parenthesized or backticked `owner/repo` on Title or Source lines.
    for line in lines.iter().take(16) {
        let is_source_line = line.starts_with("# ")
            || line.contains("Source Entry")
            || line.contains("Source Repository")
            || line.contains("Source Repositories")
            || line.contains("Source / Distribution");
        if !is_source_line {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("spun off from") || lower.contains("derived from") {
            continue;
        }
        if let Some(repo) = extract_owner_repo_token(line) {
            return Some(repo);
        }
    }
    None
}

fn extract_owner_repo_token(line: &str) -> Option<String> {
    for ch_delim in [('`', '`'), ('(', ')')] {
        let mut rest = line;
        while let Some(open) = rest.find(ch_delim.0) {
            let after = &rest[open + 1..];
            let Some(close) = after.find(ch_delim.1) else {
                break;
            };
            let inside = after[..close].trim();
            let first = inside.split_whitespace().next().unwrap_or("");
            let trimmed = first.trim_matches(['`', ',', ';', ':', '"', '\'']);
            if let Some((owner, repo)) = trimmed.split_once('/')
                && !repo.contains('/')
                && is_valid_repo_pair(owner, repo)
            {
                return Some(format!("{owner}/{repo}"));
            }
            rest = &after[close + 1..];
        }
    }
    None
}

/// Validate an explicit `github.com/<owner>/<repo>` URL pair.
/// Allows repo names ending in `.rs`, `.md`, `.js`, etc. (e.g. `EricLBuehler/mistral.rs`)
/// and real GitHub orgs whose names overlap prose tokens (e.g. `apache/apisix`, `cli/cli`).
pub fn is_valid_github_url_pair(owner: &str, repo: &str) -> bool {
    is_valid_repo_pair_inner(owner, repo, false)
}

/// Validate a bare `owner/repo` token extracted from prose or tables.
/// Rejects file-like suffixes (`.rs`, `.md`, `.ts`, `.json`, `.toml`) and prose/license tokens.
pub fn is_valid_repo_pair(owner: &str, repo: &str) -> bool {
    is_valid_repo_pair_inner(owner, repo, true)
}

fn is_valid_repo_pair_inner(owner: &str, repo: &str, strict_prose: bool) -> bool {
    const GITHUB_RESERVED_OWNERS: &[&str] = &[
        "topics",
        "orgs",
        "users",
        "settings",
        "features",
        "about",
        "site",
        "explore",
        "marketplace",
        "security",
        "pricing",
        "enterprise",
        "advisories",
    ];
    const PROSE_OWNER_DENY: &[&str] = &[
        "http",
        "https",
        "src",
        "docs",
        "refs",
        "crates",
        "packages",
        "config",
        "native",
        "design",
        "specs",
        "features",
        "research",
        "adr",
        "mit",
        "apache",
        "gpl",
        "agpl",
        "lgpl",
        "bsd",
        "isc",
        "mpl",
        "epl",
        "cli",
        "tui",
        "gui",
        "ide",
        "web",
        "mobile",
        "tablet",
        "tv",
        "ios",
        "macos",
        "linux",
        "windows",
        "ai",
        "ml",
        "llm",
        "mcp",
        "acp",
        "a2a",
        "lsp",
        "dap",
        "scip",
        "git",
        "jj",
        "pr",
        "qa",
        "sre",
        "db",
        "vm",
        "ui",
        "ux",
        "dx",
        "io",
        "api",
        "app",
        "lib",
        "bin",
        "cmd",
        "pkg",
    ];
    if strict_prose && owner.eq_ignore_ascii_case("zed") && repo.eq_ignore_ascii_case("jetbrains") {
        return false;
    }
    if owner.len() < 2 || repo.len() < 2 {
        return false;
    }
    let owner_lower = owner.to_ascii_lowercase();
    if GITHUB_RESERVED_OWNERS.contains(&owner_lower.as_str()) {
        return false;
    }
    if strict_prose && PROSE_OWNER_DENY.contains(&owner_lower.as_str()) {
        return false;
    }
    if strict_prose
        && (repo.ends_with(".md")
            || repo.ends_with(".rs")
            || repo.ends_with(".ts")
            || repo.ends_with(".json")
            || repo.ends_with(".toml"))
    {
        return false;
    }
    if owner.contains(' ') || repo.contains(' ') || repo.contains('?') || repo.contains('#') {
        return false;
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    owner.chars().all(valid_char) && repo.chars().all(valid_char)
}

/// Extract canonical Sharbh verdict from a dossier markdown string.
pub fn extract_verdict(text: &str) -> Option<&'static str> {
    for line in text.lines() {
        let verdict_part = if let Some((_, rhs)) = line.split_once("Sharbh Verdict:**") {
            Some(rhs)
        } else if line.contains("| **Verdict**") {
            line.split('|').nth(2)
        } else if let Some((_, rhs)) = line.split_once("Verdict:**") {
            Some(rhs)
        } else {
            None
        };
        if let Some(part) = verdict_part {
            let cleaned = part.trim().trim_start_matches(['*', '`', ' ']);
            for token in ["Supersede", "Foundation", "Interop", "Disqualified"] {
                if cleaned.starts_with(token) {
                    return Some(token);
                }
            }
        }
    }
    None
}

/// Extract bullet metadata field value from the top lines.
pub fn extract_meta_field(lines: &[&str], keys: &[&str]) -> Option<String> {
    for line in lines.iter().take(24) {
        let trimmed = line.trim();
        for key in keys {
            let prefix = format!("* **{key}:**");
            if let Some(rest) = trimmed.strip_prefix(&prefix) {
                return Some(rest.trim().to_owned());
            }
            let alt = format!("- **{key}:**");
            if let Some(rest) = trimmed.strip_prefix(&alt) {
                return Some(rest.trim().to_owned());
            }
        }
    }
    None
}

/// Parse `.gitmodules` into `slug -> owner/repo`.
pub fn parse_gitmodules(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(text) =
        crate::refresh::read_regular_utf8_capped(path, crate::refresh::MAX_DOSSIER_FILE_BYTES)
    else {
        return map;
    };
    let mut current_path: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("[submodule ") {
            current_path = None;
        } else if let Some(val) = trimmed.strip_prefix("path =") {
            current_path = Some(val.trim().trim_matches('/').to_owned());
        } else if let Some(val) = trimmed.strip_prefix("url =")
            && let Some(p) = &current_path
            && let Some(repo) = extract_github_repo(val.trim())
        {
            map.insert(p.clone(), repo);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-dossier-model-{label}-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn parse_gitmodules_reads_regular_file() {
        let dir = unique_tmp_dir("regular");
        let p = dir.join(".gitmodules");
        let _ = fs::write(
            &p,
            "[submodule \"demo\"]\n\tpath = vendor/demo\n\turl = https://github.com/owner/repo.git\n",
        );

        let parsed = parse_gitmodules(&p);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            parsed.get("vendor/demo").map(String::as_str),
            Some("owner/repo")
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_gitmodules_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let real = dir.join("real.gitmodules");
        let _ = fs::write(
            &real,
            "[submodule \"demo\"]\n\tpath = vendor/demo\n\turl = https://github.com/owner/repo.git\n",
        );
        let link = dir.join(".gitmodules");
        let _ = symlink(&real, &link);

        let parsed = parse_gitmodules(&link);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            parsed.is_empty(),
            "expected symlinked .gitmodules to be rejected"
        );
    }
}
