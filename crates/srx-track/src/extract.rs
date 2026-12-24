use crate::model::{
    CandidateItem, ItemKind, ItemOrigin, ItemStatus, Ledger, PollTier, SourceEntry,
    normalize_for_fingerprint,
};
use crate::safety::{
    MAX_DOC_BYTES, is_safe_rel_subpath, read_file_bounded_nofollow, strip_unsafe_controls,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub sources_scanned: usize,
    pub new_features: usize,
    pub new_pain_points: usize,
    pub new_requests: usize,
    pub new_anti_features: usize,
    pub updated_existing: usize,
    pub zero_feature_dossiers: Vec<String>,
}

#[derive(Debug, Clone)]
struct BaselineEntry {
    tokens: HashSet<String>,
    owner: String,
    spec: String,
    domain: String,
}

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "over", "under", "via", "per",
    "all", "not", "without", "only", "using", "uses", "used", "built", "pure", "rust", "native",
    "zero", "plus", "opt", "optional", "full", "local", "core", "first", "class", "multi", "mode",
    "modes", "tool", "tools", "code", "agent", "agents", "support", "based", "level", "new",
    "style", "like", "state", "file", "files", "line", "lines", "data", "run", "runs", "work",
    "works", "system", "model", "models", "check", "checks",
];

const REPO_PREFIX_DENYLIST: &[&str] = &[
    "src",
    "docs",
    "refs",
    "crates",
    "session",
    "packages",
    "config",
    "native",
    "port",
    "v0",
    "v1",
    "v2",
    "v3",
    "http",
    "https",
    "usr",
    "etc",
    "opt",
    "api",
    "io",
    "app",
    "lib",
    "bin",
    "cmd",
    "pkg",
    "internal",
    "test",
    "tests",
    "examples",
    "scripts",
    "features",
    "design",
    "dossiers",
    "specs",
    "adr",
    "research",
    "cloud",
    "mobile",
    "mit",
    "apache",
    "gpl",
    "agpl",
    "lgpl",
    "bsd",
    "isc",
    "mpl",
    "epl",
    "proprietary",
    "text",
    "json",
    "html",
    "xml",
    "grpc",
    "rest",
    "ssh",
    "wsl",
    "cli",
    "tui",
    "gui",
    "ide",
    "web",
    "tv",
    "ios",
    "macos",
    "linux",
    "windows",
    "ci",
    "cd",
    "ai",
    "ml",
    "llm",
    "mcp",
    "acp",
    "a2a",
    "lsp",
    "dap",
    "scip",
    "otlp",
    "sarif",
    "wasi",
    "wasm",
    "dom",
    "css",
    "sql",
    "fts",
    "pty",
    "tty",
    "vt",
    "git",
    "jj",
    "pr",
    "qa",
    "sre",
    "db",
    "vm",
    "k8s",
    "cncf",
    "ui",
    "ux",
    "dx",
    "kv",
    "cas",
    "ccr",
    "vad",
    "stt",
    "tts",
    "api-key",
    "no",
    "yes",
    "or",
    "and",
    "of",
    "in",
    "on",
    "to",
    "by",
    "as",
    "at",
];

const REPO_EXACT_DENYLIST: &[&str] = &["zed/jetbrains"];

const REPO_EXT_DENYLIST: &[&str] = &[
    ".md", ".mdx", ".json", ".toml", ".rs", ".ts", ".tsx", ".js", ".jsx", ".yml", ".yaml", ".sh",
    ".ps1", ".c", ".cc", ".cpp", ".h", ".txt", ".py", ".go", ".rb", ".swift", ".kt", ".java",
    ".css", ".html", ".xml", ".sql", ".lock", ".cfg", ".ini", ".proto", ".wasm", ".cwasm", ".svg",
    ".png", ".jpg", ".pdf",
];

const KNOWN_OWNERS: &[&str] = &[
    "srx-computer",
    "srx-telemetry",
    "srx-webview",
    "srx-cluster",
    "srx-sandbox",
    "srx-remote",
    "srx-policy",
    "srx-oracle",
    "srx-verify",
    "srx-editor",
    "srx-collab",
    "srx-kernel",
    "srx-design",
    "srx-mobile",
    "srx-debug",
    "srx-dream",
    "srx-index",
    "srx-agent",
    "srx-voice",
    "srx-relay",
    "srx-icons",
    "srx-proto",
    "srx-wasm",
    "srx-bots",
    "srx-lint",
    "srx-auth",
    "srx-mcp",
    "srx-vcs",
    "srx-pty",
    "srx-llm",
    "srx-tui",
    "srx-web",
    "srx-kit",
    "srx-ui",
    "srxd",
];

pub fn scan_into_ledger(
    root: &Path,
    ledger: &mut Ledger,
    is_bootstrap: bool,
    today: &str,
) -> Result<ScanReport, String> {
    let mut report = ScanReport::default();
    let submodules = parse_gitmodules(&root.join(".gitmodules"));
    let baseline = parse_matrix_baseline(&root.join("features/matrix.md"));

    // 1. Scan all dossiers/*/README.md dossiers.
    let dossier_paths = collect_dossier_paths(&root.join("dossiers"))?;
    for path in dossier_paths {
        let Some(slug) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let text = read_file_bounded_nofollow(&path, MAX_DOC_BYTES)?;
        let (source, candidates, feat_count) =
            parse_dossier(&slug, &text, &submodules, &baseline, is_bootstrap);
        ledger.upsert_source(source);
        report.sources_scanned += 1;
        if feat_count == 0 {
            report.zero_feature_dossiers.push(slug);
        }
        for cand in candidates {
            record_candidate(ledger, cand, today, &mut report);
        }
    }

    // 2. Scan features/wishlist.md (demands, pain points, anti-features, W-*/U-* tags).
    let wishlist_path = root.join("features/wishlist.md");
    if wishlist_path.is_file() {
        let text = read_file_bounded_nofollow(&wishlist_path, MAX_DOC_BYTES)?;
        for cand in parse_wishlist(&text, is_bootstrap) {
            record_candidate(ledger, cand, today, &mut report);
        }
    }

    Ok(report)
}

fn record_candidate(
    ledger: &mut Ledger,
    candidate: CandidateItem,
    today: &str,
    report: &mut ScanReport,
) {
    let kind = candidate.kind;
    if ledger.upsert_item(candidate, today).is_some() {
        match kind {
            ItemKind::Feature => report.new_features += 1,
            ItemKind::PainPoint => report.new_pain_points += 1,
            ItemKind::FeatureRequest => report.new_requests += 1,
            ItemKind::AntiFeature => report.new_anti_features += 1,
        }
    } else {
        report.updated_existing += 1;
    }
}

const MAX_DOSSIER_DIR_ENTRIES: usize = 4_096;

pub fn collect_dossier_paths(design_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    match fs::symlink_metadata(design_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(paths),
        Err(e) => return Err(format!("failed to stat {}: {e}", design_dir.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlinked design directory: {}",
                design_dir.display()
            ));
        }
        Ok(meta) if !meta.file_type().is_dir() => return Ok(paths),
        Ok(_) => {}
    }
    let entries = fs::read_dir(design_dir)
        .map_err(|e| format!("failed to read {}: {e}", design_dir.display()))?;
    for entry in entries.take(MAX_DOSSIER_DIR_ENTRIES) {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file type error: {e}"))?;
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let readme = entry.path().join("README.md");
        if let Ok(meta) = fs::symlink_metadata(&readme)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            paths.push(readme);
        }
    }
    paths.sort();
    Ok(paths)
}

pub fn parse_gitmodules(path: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(text) = read_file_bounded_nofollow(path, MAX_DOC_BYTES) else {
        return out;
    };
    let mut current_path: Option<String> = None;
    let mut current_url: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("[submodule ") {
            if let (Some(p), Some(u)) = (current_path.take(), current_url.take())
                && is_safe_rel_subpath(&p)
                && let Some(repo) = extract_github_repo_from_str(&u)
            {
                out.insert(p, repo);
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "path" {
                current_path = Some(val.to_owned());
            } else if key == "url" {
                current_url = Some(val.to_owned());
            }
        }
    }
    if let (Some(p), Some(u)) = (current_path, current_url)
        && is_safe_rel_subpath(&p)
        && let Some(repo) = extract_github_repo_from_str(&u)
    {
        out.insert(p, repo);
    }
    out
}

fn parse_matrix_baseline(path: &Path) -> Vec<BaselineEntry> {
    let mut entries = Vec::new();
    let Ok(text) = read_file_bounded_nofollow(path, MAX_DOC_BYTES) else {
        return entries;
    };
    let mut current_domain = "Ecosystem and Interop".to_owned();
    let mut in_master = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 1.") || trimmed.starts_with("## 4.") {
            in_master = true;
            continue;
        }
        if trimmed.starts_with("## 2.")
            || trimmed.starts_with("## 3.")
            || trimmed.starts_with("## 5.")
        {
            in_master = false;
            continue;
        }
        if !in_master {
            continue;
        }
        if let Some(heading) = trimmed.strip_prefix("### ") {
            current_domain = map_matrix_heading_to_domain(heading);
            continue;
        }
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() < 4 {
            continue;
        }
        let feat = cols[1];
        if feat.is_empty()
            || feat.eq_ignore_ascii_case("Feature")
            || feat.eq_ignore_ascii_case("Capability")
            || feat.chars().all(|c| c == ':' || c == '-' || c == ' ')
        {
            continue;
        }
        let tokens = significant_tokens(feat);
        if tokens.is_empty() {
            continue;
        }
        let last_col = cols.get(cols.len() - 2).copied().unwrap_or("");
        let owner = extract_owner_token(last_col).unwrap_or_else(|| "unassigned".to_owned());
        let spec = extract_md_link_target(last_col)
            .map(|t| normalize_spec_ref(&t))
            .unwrap_or_default();
        entries.push(BaselineEntry {
            tokens,
            owner,
            spec,
            domain: current_domain.clone(),
        });
    }
    entries
}

fn map_matrix_heading_to_domain(heading: &str) -> String {
    let h = heading.to_ascii_lowercase();
    if h.contains("terminal") || h.contains("multiplexer") {
        "Terminal and Multiplexer".to_owned()
    } else if h.contains("editor") || h.contains("morphing") {
        "Editor and UI".to_owned()
    } else if h.contains("orchestration") || h.contains("task dag") {
        "Multi-Agent Orchestration".to_owned()
    } else if h.contains("token") || h.contains("context") {
        "Token Optimization".to_owned()
    } else if h.contains("auth") || h.contains("provider") {
        "Auth and Provider Routing".to_owned()
    } else if h.contains("security") || h.contains("sandbox") {
        "Security and Sandboxing".to_owned()
    } else if h.contains("verification") || h.contains("holdout") {
        "Verification and Oracle".to_owned()
    } else if h.contains("vcs") || h.contains("worktree") || h.contains("git") {
        "VCS and Worktrees".to_owned()
    } else if h.contains("llm") || h.contains("compute") || h.contains("cluster") {
        "Local LLM and Compute".to_owned()
    } else if h.contains("collaboration") || h.contains("crdt") {
        "Collaboration and CRDT".to_owned()
    } else if h.contains("voice") || h.contains("dictation") {
        "Voice and Accessibility".to_owned()
    } else if h.contains("skill") || h.contains("spec") || h.contains("ste100") {
        "Skills and Specs".to_owned()
    } else if h.contains("database") || h.contains("telemetry") {
        "Database and Telemetry".to_owned()
    } else if h.contains("iconography")
        || h.contains("surface")
        || h.contains("interface")
        || h.contains("software factories")
    {
        "Surfaces and Packaging".to_owned()
    } else {
        "Ecosystem and Interop".to_owned()
    }
}

fn parse_dossier(
    slug: &str,
    text: &str,
    submodules: &BTreeMap<String, String>,
    baseline: &[BaselineEntry],
    is_bootstrap: bool,
) -> (SourceEntry, Vec<CandidateItem>, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let title = extract_h1_title(&lines).unwrap_or_else(|| slug.to_owned());
    let name = clean_inline_markdown(&title);
    let track = extract_header_field(&lines, &["Category"])
        .map(|s| sanitize_cell(&s, 100))
        .unwrap_or_else(|| "Uncategorized".to_owned());
    let license = extract_header_field(&lines, &["Access & License", "Access and License"])
        .map(|s| sanitize_cell(&s, 120))
        .unwrap_or_else(|| "Unknown".to_owned());
    let verdict = extract_verdict(text).unwrap_or("Unknown").to_owned();
    let local_checkout = if submodules.contains_key(slug) {
        Some(slug.to_owned())
    } else {
        None
    };
    let upstream_repo = submodules
        .get(slug)
        .cloned()
        .or_else(|| extract_dossier_upstream_repo(&lines));
    let poll_tier = if local_checkout.is_some() {
        PollTier::Tier1Submodule
    } else if upstream_repo.is_some() {
        match verdict.as_str() {
            "Supersede" => PollTier::Tier2Supersede,
            "Foundation" => PollTier::Tier3Foundation,
            "Interop" => PollTier::Tier4Interop,
            _ => PollTier::None,
        }
    } else {
        PollTier::None
    };
    let dossier_path = format!("dossiers/{slug}/README.md");
    let source = SourceEntry {
        slug: slug.to_owned(),
        name: name.clone(),
        track: track.clone(),
        verdict: verdict.clone(),
        license,
        dossier_path: dossier_path.clone(),
        local_checkout,
        upstream_repo,
        poll_tier,
        last_checked_ref: None,
        last_release_tag: None,
        last_polled_at: None,
    };

    let default_domain = map_category_to_domain(&track);
    let mitigation_text = extract_sharbh_section_text(&lines);
    let default_owner = extract_owner_token(&mitigation_text)
        .unwrap_or_else(|| default_owner_for_domain(&default_domain).to_owned());
    let has_mitigation = !mitigation_text.trim().is_empty();

    let mut candidates = Vec::new();
    let mut seen_titles: HashSet<String> = HashSet::new();
    let mut feature_count = 0usize;

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum SectionMode {
        None,
        Features,
        PainPoints,
        SharbhHow,
    }

    let mut mode = SectionMode::None;
    let mut sub_mode = SectionMode::None;
    let mut section_prose: Option<(usize, String)> = None;
    let mut section_has_bullets = false;

    let flush_prose = |prose: &mut Option<(usize, String)>,
                       has_bullets: bool,
                       candidates: &mut Vec<CandidateItem>,
                       seen: &mut HashSet<String>,
                       feat_count: &mut usize| {
        if let Some((line_no, raw)) = prose.take()
            && !has_bullets
        {
            let first = first_sentence(&raw);
            let cleaned = clean_inline_markdown(&first);
            if cleaned.len() >= 12 {
                let (item_title, item_summary) = split_title_summary(&cleaned);
                let norm = normalize_for_fingerprint(&format!("F|{item_title}"));
                if seen.insert(norm) {
                    let matched = match_baseline(&item_title, &item_summary, baseline);
                    let (owner, spec, domain) = if let Some(b) = matched {
                        (b.owner.clone(), b.spec.clone(), b.domain.clone())
                    } else {
                        (default_owner.clone(), String::new(), default_domain.clone())
                    };
                    let (status, approved_by, note) =
                        bootstrap_feature_status(is_bootstrap, matched.is_some(), &verdict);
                    candidates.push(CandidateItem {
                        kind: ItemKind::Feature,
                        source_slug: slug.to_owned(),
                        source_name: name.clone(),
                        verdict: verdict.clone(),
                        domain,
                        title: item_title,
                        summary: item_summary,
                        origin: ItemOrigin::Dossier,
                        origin_ref: format!("{dossier_path}#L{line_no}"),
                        sharbh_owner: owner,
                        sharbh_spec: spec,
                        initial_status: status,
                        priority: priority_for_tier(poll_tier),
                        approved_by,
                        decision_note: note,
                    });
                    *feat_count += 1;
                }
            }
        }
    };

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if let Some(h2) = trimmed.strip_prefix("## ") {
            if mode == SectionMode::Features {
                flush_prose(
                    &mut section_prose,
                    section_has_bullets,
                    &mut candidates,
                    &mut seen_titles,
                    &mut feature_count,
                );
            }
            let lower = h2.to_ascii_lowercase();
            mode = if lower.contains("core concept")
                || lower.contains("core capabilit")
                || lower.contains("source-verified")
                || lower.contains("overview")
            {
                section_has_bullets = false;
                section_prose = None;
                SectionMode::Features
            } else if lower.contains("trade-off") || lower.contains("limitation") {
                SectionMode::PainPoints
            } else if lower.contains("how sharbh surpasses") {
                SectionMode::SharbhHow
            } else {
                SectionMode::None
            };
            sub_mode = SectionMode::None;
            continue;
        }
        if let Some(h3) = trimmed.strip_prefix("### ") {
            let lower = h3.to_ascii_lowercase();
            if mode == SectionMode::SharbhHow {
                sub_mode = if lower.contains("what makes") {
                    SectionMode::Features
                } else if lower.contains("structural weakness")
                    || lower.contains("refuses to inherit")
                {
                    SectionMode::PainPoints
                } else {
                    SectionMode::None
                };
            } else if mode == SectionMode::Features {
                if lower.contains("license hazard") || lower.contains("failure modes") {
                    sub_mode = SectionMode::PainPoints;
                } else {
                    sub_mode = SectionMode::Features;
                }
            } else if mode == SectionMode::PainPoints {
                sub_mode = SectionMode::PainPoints;
            }
            continue;
        }

        let active = match mode {
            SectionMode::SharbhHow => sub_mode,
            SectionMode::Features => {
                if sub_mode == SectionMode::PainPoints {
                    SectionMode::PainPoints
                } else {
                    SectionMode::Features
                }
            }
            SectionMode::PainPoints => SectionMode::PainPoints,
            SectionMode::None => SectionMode::None,
        };

        if active == SectionMode::None {
            continue;
        }

        if let Some(item_text) = extract_bullet_text(line) {
            // Skip blockquote lines or pure metadata lines.
            if item_text.len() < 10 {
                continue;
            }
            if active == SectionMode::Features {
                section_has_bullets = true;
            }
            let (item_title, item_summary) = split_title_summary(&item_text);
            if item_title.len() < 4 {
                continue;
            }
            let prefix = if active == SectionMode::Features {
                "F"
            } else {
                "P"
            };
            let norm = normalize_for_fingerprint(&format!("{prefix}|{item_title}"));
            if !seen_titles.insert(norm) {
                continue;
            }
            if active == SectionMode::Features {
                let matched = match_baseline(&item_title, &item_summary, baseline);
                let (owner, spec, domain) = if let Some(b) = matched {
                    (b.owner.clone(), b.spec.clone(), b.domain.clone())
                } else {
                    (
                        extract_owner_token(&item_text).unwrap_or_else(|| default_owner.clone()),
                        String::new(),
                        refine_domain(&default_domain, &item_title, &item_summary),
                    )
                };
                let (status, approved_by, note) =
                    bootstrap_feature_status(is_bootstrap, matched.is_some(), &verdict);
                candidates.push(CandidateItem {
                    kind: ItemKind::Feature,
                    source_slug: slug.to_owned(),
                    source_name: name.clone(),
                    verdict: verdict.clone(),
                    domain,
                    title: item_title,
                    summary: item_summary,
                    origin: ItemOrigin::Dossier,
                    origin_ref: format!("{dossier_path}#L{line_no}"),
                    sharbh_owner: owner,
                    sharbh_spec: spec,
                    initial_status: status,
                    priority: priority_for_tier(poll_tier),
                    approved_by,
                    decision_note: note,
                });
                feature_count += 1;
            } else {
                let owner =
                    extract_owner_token(&item_text).unwrap_or_else(|| default_owner.clone());
                let domain = refine_domain(&default_domain, &item_title, &item_summary);
                let (status, approved_by, note) = if is_bootstrap && has_mitigation {
                    (
                        ItemStatus::Approved,
                        Some("dossier-mitigation".to_owned()),
                        Some("Addressed in dossier mitigation section.".to_owned()),
                    )
                } else {
                    (ItemStatus::PendingApproval, None, None)
                };
                candidates.push(CandidateItem {
                    kind: ItemKind::PainPoint,
                    source_slug: slug.to_owned(),
                    source_name: name.clone(),
                    verdict: verdict.clone(),
                    domain,
                    title: item_title,
                    summary: item_summary,
                    origin: ItemOrigin::Dossier,
                    origin_ref: format!("{dossier_path}#L{line_no}"),
                    sharbh_owner: owner,
                    sharbh_spec: String::new(),
                    initial_status: status,
                    priority: priority_for_tier(poll_tier),
                    approved_by,
                    decision_note: note,
                });
            }
        } else if active == SectionMode::Features
            && mode == SectionMode::Features
            && section_prose.is_none()
            && !trimmed.is_empty()
            && !trimmed.starts_with('|')
            && !trimmed.starts_with('>')
            && !trimmed.starts_with("```")
            && !trimmed.starts_with("---")
        {
            section_prose = Some((line_no, trimmed.to_owned()));
        }
    }

    if mode == SectionMode::Features {
        flush_prose(
            &mut section_prose,
            section_has_bullets,
            &mut candidates,
            &mut seen_titles,
            &mut feature_count,
        );
    }

    // Fallback: if a dossier yielded 0 features from H2/H3 bullets, synthesize 1 from H1/category.
    if feature_count == 0 {
        let fallback_title = sanitize_cell(&format!("{name} core capability"), 90);
        let fallback_summary =
            sanitize_cell(&format!("Primary capability audited in {track}."), 180);
        let (status, approved_by, note) = bootstrap_feature_status(is_bootstrap, false, &verdict);
        candidates.push(CandidateItem {
            kind: ItemKind::Feature,
            source_slug: slug.to_owned(),
            source_name: name,
            verdict,
            domain: default_domain,
            title: fallback_title,
            summary: fallback_summary,
            origin: ItemOrigin::Dossier,
            origin_ref: format!("{dossier_path}#L1"),
            sharbh_owner: default_owner,
            sharbh_spec: String::new(),
            initial_status: status,
            priority: priority_for_tier(poll_tier),
            approved_by,
            decision_note: note,
        });
        feature_count = 1;
    }

    (source, candidates, feature_count)
}

fn bootstrap_feature_status(
    is_bootstrap: bool,
    matched_baseline: bool,
    verdict: &str,
) -> (ItemStatus, Option<String>, Option<String>) {
    if !is_bootstrap {
        return (ItemStatus::PendingApproval, None, None);
    }
    if matched_baseline {
        return (
            ItemStatus::Approved,
            Some("matrix-baseline".to_owned()),
            Some("Covered in features/matrix.md.".to_owned()),
        );
    }
    if verdict == "Disqualified" {
        return (
            ItemStatus::PendingApproval,
            None,
            Some("Clean-room concept candidate from Disqualified dossier: evaluate for Apache-2.0 pure-Rust design with zero code, prompt, or schema reuse.".to_owned()),
        );
    }
    (ItemStatus::PendingApproval, None, None)
}

fn parse_wishlist(text: &str, is_bootstrap: bool) -> Vec<CandidateItem> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();

    // First collect W-*/U-* folded register IDs from Section 6 so Section 4 notes link clearly.
    let mut folded_ids: Vec<(String, String)> = Vec::new();
    let mut in_sec6 = false;
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("## 6.") {
            in_sec6 = true;
            continue;
        }
        if in_sec6 && trimmed.starts_with("## ") {
            in_sec6 = false;
            continue;
        }
        if in_sec6 && trimmed.starts_with('|') {
            let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
            if cols.len() >= 5 {
                let id_tok = cols[1].trim_matches(['`', ' ', '*']);
                if (id_tok.starts_with("W-") || id_tok.starts_with("U-")) && id_tok.len() >= 4 {
                    folded_ids.push((id_tok.to_owned(), clean_inline_markdown(cols[2])));
                }
            }
        }
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum WishSec {
        None,
        Demands,
        AntiFeatures,
        FoldedGaps,
    }

    let mut sec = WishSec::None;
    let mut domain = "Ecosystem and Interop".to_owned();
    let mut seen_folded: HashSet<String> = HashSet::new();

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("## 4.") {
            sec = WishSec::Demands;
            continue;
        }
        if trimmed.starts_with("## 5.") {
            sec = WishSec::AntiFeatures;
            continue;
        }
        if trimmed.starts_with("## 6.") {
            sec = WishSec::FoldedGaps;
            continue;
        }
        if trimmed.starts_with("## 7.") {
            sec = WishSec::None;
            continue;
        }
        if let Some(h3) = trimmed.strip_prefix("### ") {
            if sec == WishSec::Demands {
                domain = map_matrix_heading_to_domain(h3);
            }
            continue;
        }
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }
        let c1 = cols[1];
        if c1.is_empty()
            || c1.eq_ignore_ascii_case("Demand")
            || c1.eq_ignore_ascii_case("Anti-Feature")
            || c1.eq_ignore_ascii_case("ID")
            || c1.chars().all(|c| c == ':' || c == '-' || c == ' ')
        {
            continue;
        }

        match sec {
            WishSec::Demands if cols.len() >= 6 => {
                let demand = clean_inline_markdown(c1);
                let pain = clean_inline_markdown(cols[2]);
                let status_col = cols[4];
                let owner_col = cols[5];
                let owner =
                    extract_owner_token(owner_col).unwrap_or_else(|| "unassigned".to_owned());
                let spec = extract_md_link_target(owner_col)
                    .map(|t| normalize_spec_ref(&t))
                    .unwrap_or_default();
                let is_covered = status_col.contains("Covered");
                let is_folded = is_covered
                    || status_col.contains("Partial")
                    || status_col.contains("Net-New Gap");
                let (req_status, req_by, req_note) = if !is_bootstrap {
                    (ItemStatus::PendingApproval, None, None)
                } else if is_covered {
                    (
                        ItemStatus::Approved,
                        Some("wishlist-baseline".to_owned()),
                        Some("Covered in Sharbh specs; pending crate implementation.".to_owned()),
                    )
                } else if is_folded && !folded_ids.is_empty() {
                    (
                        ItemStatus::Approved,
                        Some("wishlist-register".to_owned()),
                        Some("Folded into specs; pending crate implementation.".to_owned()),
                    )
                } else {
                    (ItemStatus::PendingApproval, None, None)
                };

                out.push(CandidateItem {
                    kind: ItemKind::FeatureRequest,
                    source_slug: "wishlist".to_owned(),
                    source_name: "ADE Community Wishlist".to_owned(),
                    verdict: "Supersede".to_owned(),
                    domain: domain.clone(),
                    title: sanitize_cell(&demand, 90),
                    summary: sanitize_cell(&format!("Pain: {pain}"), 180),
                    origin: ItemOrigin::Wishlist,
                    origin_ref: format!("features/wishlist.md#L{line_no}"),
                    sharbh_owner: owner.clone(),
                    sharbh_spec: spec.clone(),
                    initial_status: req_status,
                    priority: "high".to_owned(),
                    approved_by: req_by,
                    decision_note: req_note,
                });

                // Also emit the developer pain point attributed to wishlist.
                if pain.len() >= 8 {
                    let (pain_status, pain_by, pain_note) = if is_bootstrap {
                        (
                            ItemStatus::Approved,
                            Some("wishlist-baseline".to_owned()),
                            Some("Tracked from features/wishlist.md.".to_owned()),
                        )
                    } else {
                        (ItemStatus::PendingApproval, None, None)
                    };
                    out.push(CandidateItem {
                        kind: ItemKind::PainPoint,
                        source_slug: "wishlist".to_owned(),
                        source_name: "ADE Community Wishlist".to_owned(),
                        verdict: "Supersede".to_owned(),
                        domain: domain.clone(),
                        title: sanitize_cell(&pain, 90),
                        summary: sanitize_cell(&format!("Linked demand: {demand}"), 180),
                        origin: ItemOrigin::Wishlist,
                        origin_ref: format!("features/wishlist.md#L{line_no}"),
                        sharbh_owner: owner,
                        sharbh_spec: spec,
                        initial_status: pain_status,
                        priority: "high".to_owned(),
                        approved_by: pain_by,
                        decision_note: pain_note,
                    });
                }
            }
            WishSec::AntiFeatures => {
                let anti = clean_inline_markdown(c1);
                let complaint = clean_inline_markdown(cols[2]);
                let refusal = clean_inline_markdown(cols[4]);
                out.push(CandidateItem {
                    kind: ItemKind::AntiFeature,
                    source_slug: "wishlist".to_owned(),
                    source_name: "ADE Community Wishlist".to_owned(),
                    verdict: "Disqualified".to_owned(),
                    domain: "Security and Sandboxing".to_owned(),
                    title: sanitize_cell(&anti, 90),
                    summary: sanitize_cell(&complaint, 180),
                    origin: ItemOrigin::Wishlist,
                    origin_ref: format!("features/wishlist.md#L{line_no}"),
                    sharbh_owner: "srxd".to_owned(),
                    sharbh_spec: "features/wishlist.md".to_owned(),
                    initial_status: ItemStatus::Rejected,
                    priority: "low".to_owned(),
                    approved_by: Some("anti-feature-policy".to_owned()),
                    decision_note: Some(sanitize_cell(&refusal, 160)),
                });
            }
            WishSec::FoldedGaps => {
                let id_tok = c1.trim_matches(['`', ' ', '*']);
                if (id_tok.starts_with("W-") || id_tok.starts_with("U-"))
                    && seen_folded.insert(id_tok.to_owned())
                {
                    let label = clean_inline_markdown(cols[2]);
                    let spec_col = clean_inline_markdown(cols[3]);
                    let detail = clean_inline_markdown(cols.get(4).copied().unwrap_or(""));
                    let owner = extract_owner_token(cols[3])
                        .or_else(|| extract_owner_token(cols.get(4).copied().unwrap_or("")))
                        .unwrap_or_else(|| "unassigned".to_owned());
                    let (status, by, note) = if is_bootstrap {
                        (
                            ItemStatus::Approved,
                            Some("wishlist-register".to_owned()),
                            Some("Folded into specs; pending crate implementation.".to_owned()),
                        )
                    } else {
                        (ItemStatus::PendingApproval, None, None)
                    };
                    out.push(CandidateItem {
                        kind: ItemKind::FeatureRequest,
                        source_slug: "wishlist".to_owned(),
                        source_name: "ADE Community Wishlist".to_owned(),
                        verdict: "Supersede".to_owned(),
                        domain: refine_domain(&domain, &label, &detail),
                        title: sanitize_cell(&format!("{id_tok}: {label}"), 90),
                        summary: sanitize_cell(&detail, 180),
                        origin: ItemOrigin::Wishlist,
                        origin_ref: format!("features/wishlist.md#L{line_no}"),
                        sharbh_owner: owner,
                        sharbh_spec: sanitize_cell(&spec_col, 60),
                        initial_status: status,
                        priority: "high".to_owned(),
                        approved_by: by,
                        decision_note: note,
                    });
                }
            }
            _ => {}
        }
    }

    out
}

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

fn extract_h1_title(lines: &[&str]) -> Option<String> {
    for line in lines.iter().take(10) {
        if let Some(rest) = line.strip_prefix("# ") {
            return Some(rest.trim().to_owned());
        }
    }
    None
}

fn extract_header_field(lines: &[&str], keys: &[&str]) -> Option<String> {
    for line in lines.iter().take(18) {
        let trimmed = line.trim();
        for key in keys {
            let marker = format!("**{key}:**");
            if let Some((_, rhs)) = trimmed.split_once(&marker) {
                return Some(clean_inline_markdown(rhs));
            }
        }
    }
    None
}

fn extract_sharbh_section_text(lines: &[&str]) -> String {
    let mut active = false;
    let mut out = String::new();
    for line in lines {
        let trimmed = line.trim();
        if let Some(h2) = trimmed.strip_prefix("## ") {
            active = h2.to_ascii_lowercase().contains("how sharbh surpasses");
            continue;
        }
        if active {
            out.push_str(trimmed);
            out.push(' ');
        }
    }
    out
}

pub fn extract_dossier_upstream_repo(lines: &[&str]) -> Option<String> {
    // Pass 1: explicit github.com URL in top 18 lines.
    for line in lines.iter().take(18) {
        if let Some(repo) = extract_github_repo_from_str(line) {
            return Some(repo);
        }
    }
    // Pass 2: parenthesized or backticked owner/repo on title or Source lines.
    for line in lines.iter().take(12) {
        let is_source_line = line.starts_with("# ")
            || line.contains("Source Entry")
            || line.contains("Source Repository")
            || line.contains("Source Repositories")
            || line.contains("Source / Distribution");
        if !is_source_line {
            continue;
        }
        if let Some(repo) = extract_owner_repo_token(line) {
            // Skip "spun off from <repo>" / "derived from <repo>" attribution notes.
            if line.to_ascii_lowercase().contains("spun off from")
                || line.to_ascii_lowercase().contains("derived from")
            {
                continue;
            }
            return Some(repo);
        }
    }
    None
}

pub fn extract_github_repo_from_str(s: &str) -> Option<String> {
    for needle in [
        "https://github.com/",
        "http://github.com/",
        "git@github.com:",
        "github.com/",
    ] {
        let mut rest = s;
        while let Some(idx) = rest.find(needle) {
            let after = &rest[idx + needle.len()..];
            let candidate: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
                .collect();
            let mut parts = candidate.splitn(3, '/');
            if let (Some(owner), Some(repo_raw)) = (parts.next(), parts.next()) {
                let repo = repo_raw
                    .trim_end_matches(['.', ','])
                    .trim_end_matches(".git");
                if is_valid_github_pair(owner, repo) {
                    return Some(format!("{owner}/{repo}"));
                }
            }
            rest = after;
        }
    }
    None
}

pub fn extract_owner_repo_token(line: &str) -> Option<String> {
    // Check inside backticks first, then parentheses.
    let mut candidates = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            candidates.push(&after[..end]);
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    let mut rest = line;
    while let Some(start) = rest.find('(') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find(')') {
            let inner = &after[..end];
            for token in inner.split([' ', ',', ';']) {
                candidates.push(token.trim_matches(['`', '*', '"', '\'']));
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    for cand in candidates {
        let trimmed = cand.trim().trim_end_matches(".git");
        let mut parts = trimmed.split('/');
        if let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next())
            && is_valid_github_pair(owner, repo)
        {
            return Some(format!("{owner}/{repo}"));
        }
    }
    None
}

pub fn is_valid_github_pair(owner: &str, repo: &str) -> bool {
    if owner.is_empty() || owner.len() > 39 || repo.is_empty() || repo.len() > 100 {
        return false;
    }
    let owner_bytes = owner.as_bytes();
    if !owner_bytes[0].is_ascii_alphanumeric() || owner.ends_with('-') {
        return false;
    }
    if !owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return false;
    }
    let repo_bytes = repo.as_bytes();
    if !repo_bytes[0].is_ascii_alphanumeric() || repo.contains("..") {
        return false;
    }
    if !repo
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return false;
    }
    let owner_lower = owner.to_ascii_lowercase();
    let repo_lower = repo.to_ascii_lowercase();
    if REPO_EXACT_DENYLIST.contains(&format!("{owner_lower}/{repo_lower}").as_str()) {
        return false;
    }
    if REPO_PREFIX_DENYLIST.contains(&owner_lower.as_str()) {
        return false;
    }
    if REPO_EXT_DENYLIST
        .iter()
        .any(|ext| repo_lower.ends_with(ext))
    {
        return false;
    }
    // Reject obvious version strings or single-letter segments.
    if owner_lower.len() < 2 || repo_lower.len() < 2 {
        return false;
    }
    if owner_lower.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    true
}

fn extract_bullet_text(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let rest = if let Some(r) = trimmed.strip_prefix("* ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("- ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("+ ") {
        r
    } else {
        // Numbered list item: e.g. "1. Foo"
        let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len > 0 && trimmed.as_bytes().get(digit_len..digit_len + 2) == Some(b". ") {
            &trimmed[digit_len + 2..]
        } else {
            return None;
        }
    };
    let cleaned = clean_inline_markdown(rest);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn first_sentence(s: &str) -> String {
    let mut end = s.len();
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'.' && (i + 1 == bytes.len() || bytes[i + 1] == b' ') && i >= 20 {
            end = i + 1;
            break;
        }
    }
    s[..end].trim().to_owned()
}

fn split_title_summary(text: &str) -> (String, String) {
    let full = clean_inline_markdown(text);
    if let Some((head, tail)) = full.split_once(": ") {
        let h = sanitize_cell(head, 90);
        let t = sanitize_cell(tail, 180);
        if h.len() >= 4 && h.len() <= 90 {
            return (h, t);
        }
    }
    let title = sanitize_cell(&full, 90);
    let summary = sanitize_cell(&full, 180);
    (title, summary)
}

pub fn clean_inline_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        // Replace markdown links [label](url) with label.
        if chars[i] == '['
            && let Some(close_bracket) = chars[i + 1..].iter().position(|&c| c == ']')
        {
            let cb = i + 1 + close_bracket;
            if chars.get(cb + 1) == Some(&'(')
                && let Some(close_paren) = chars[cb + 2..].iter().position(|&c| c == ')')
            {
                let label: String = chars[i + 1..cb].iter().collect();
                out.push_str(&label);
                i = cb + 2 + close_paren + 1;
                continue;
            }
        }
        // Strip emphasis markers `**` and `__`.
        if (chars[i] == '*' || chars[i] == '_') && chars.get(i + 1) == Some(&chars[i]) {
            i += 2;
            continue;
        }
        if chars[i] == '`' {
            i += 1;
            continue;
        }
        if matches!(chars[i], '\n' | '\r' | '\t') {
            out.push(' ');
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    collapse_spaces(&out)
        .trim_matches(|c: char| matches!(c, ' ' | '*' | ':' | '-'))
        .to_owned()
}

pub fn sanitize_cell(raw: &str, max_chars: usize) -> String {
    let stripped = strip_unsafe_controls(raw);
    let cleaned = collapse_spaces(&stripped);
    let linkified = linkify_bare_arxiv(&cleaned);
    let escaped = linkified.replace('|', "/");
    truncate_chars(&escaped, max_chars)
}

fn collapse_spaces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim().to_owned()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out = String::new();
    for ch in s.chars().take(max_chars.saturating_sub(3)) {
        out.push(ch);
    }
    out.push_str("...");
    out.trim_end().to_owned()
}

/// Convert bare arXiv IDs (`YYMM.NNNNN` or `YYMM.NNNNNvN`) into clickable links.
pub fn linkify_bare_arxiv(s: &str) -> String {
    if s.contains("arxiv.org/abs/") {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 10 <= bytes.len()
            && bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4] == b'.'
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
        {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.');
            let mut end = i + 9;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let digits_after = end - (i + 5);
            let mut ver_end = end;
            if ver_end < bytes.len() && bytes[ver_end] == b'v' {
                let mut k = ver_end + 1;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k > ver_end + 1 {
                    ver_end = k;
                }
            }
            let next_ok = ver_end == bytes.len()
                || (!bytes[ver_end].is_ascii_alphanumeric() && bytes[ver_end] != b'.');
            if prev_ok && next_ok && (digits_after == 4 || digits_after == 5) {
                let id = &s[i..ver_end];
                out.push('[');
                out.push_str(id);
                out.push_str("](https://arxiv.org/abs/");
                out.push_str(id);
                out.push(')');
                i = ver_end;
                continue;
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn significant_tokens(s: &str) -> HashSet<String> {
    normalize_for_fingerprint(s)
        .split_whitespace()
        .filter(|w| w.len() >= 3 && !STOP_WORDS.contains(w))
        .map(str::to_owned)
        .collect()
}

fn match_baseline<'a>(
    title: &str,
    summary: &str,
    baseline: &'a [BaselineEntry],
) -> Option<&'a BaselineEntry> {
    let mut item_tokens = significant_tokens(title);
    for t in significant_tokens(summary) {
        item_tokens.insert(t);
    }
    if item_tokens.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &BaselineEntry)> = None;
    for entry in baseline {
        let overlap = entry
            .tokens
            .iter()
            .filter(|t| item_tokens.contains(*t))
            .count();
        let min_req = if entry.tokens.len() <= 2 { 2 } else { 3 };
        if overlap >= min_req {
            match best {
                Some((best_ov, _)) if overlap <= best_ov => {}
                _ => best = Some((overlap, entry)),
            }
        }
    }
    best.map(|(_, b)| b)
}

fn map_category_to_domain(track: &str) -> String {
    let t = track.to_ascii_lowercase();
    if t.contains("terminal")
        || t.contains("multiplexer")
        || t.contains("section 1.")
        || t.contains("track 1")
    {
        "Terminal and Multiplexer".to_owned()
    } else if t.contains("orchestrat")
        || t.contains("worktree")
        || t.contains("section 2.")
        || t.contains("track 2")
    {
        "Multi-Agent Orchestration".to_owned()
    } else if t.contains("editor")
        || t.contains("ide")
        || t.contains("section 3.")
        || t.contains("track 3")
    {
        "Editor and UI".to_owned()
    } else if t.contains("security")
        || t.contains("sandbox")
        || t.contains("vulnerability")
        || t.contains("section 6.")
        || t.contains("track 6")
    {
        "Security and Sandboxing".to_owned()
    } else if t.contains("skill")
        || t.contains("spec")
        || t.contains("planning")
        || t.contains("section 7.")
    {
        "Skills and Specs".to_owned()
    } else if t.contains("voice")
        || t.contains("dictation")
        || t.contains("accessib")
        || t.contains("section 13.")
    {
        "Voice and Accessibility".to_owned()
    } else if t.contains("verif")
        || t.contains("eval")
        || t.contains("bench")
        || t.contains("formal")
        || t.contains("fuzz")
    {
        "Verification and Oracle".to_owned()
    } else if t.contains("vcs")
        || t.contains("git")
        || t.contains("collab")
        || t.contains("crdt")
        || t.contains("section 16a")
    {
        "Collaboration and CRDT".to_owned()
    } else if t.contains("llm")
        || t.contains("inference")
        || t.contains("model")
        || t.contains("gpu")
        || t.contains("distill")
        || t.contains("quant")
    {
        "Local LLM and Compute".to_owned()
    } else if t.contains("token") || t.contains("compress") || t.contains("context") {
        "Token Optimization".to_owned()
    } else if t.contains("auth")
        || t.contains("oauth")
        || t.contains("proxy")
        || t.contains("gateway")
    {
        "Auth and Provider Routing".to_owned()
    } else if t.contains("database")
        || t.contains("sql")
        || t.contains("telemetry")
        || t.contains("observ")
    {
        "Database and Telemetry".to_owned()
    } else if t.contains("mobile")
        || t.contains("tablet")
        || t.contains("web")
        || t.contains("browser")
        || t.contains("surface")
        || t.contains("gui")
    {
        "Surfaces and Packaging".to_owned()
    } else {
        "Ecosystem and Interop".to_owned()
    }
}

fn refine_domain(default_domain: &str, title: &str, summary: &str) -> String {
    let combined = format!("{title} {summary}").to_ascii_lowercase();
    if combined.contains("cedar") || combined.contains("sandbox") || combined.contains("ssrf") {
        "Security and Sandboxing".to_owned()
    } else if combined.contains("worktree")
        || combined.contains("merge queue")
        || combined.contains("clonefile")
    {
        "VCS and Worktrees".to_owned()
    } else if combined.contains("pty")
        || combined.contains("osc 133")
        || combined.contains("osc 7501")
        || combined.contains("scrollback")
    {
        "Terminal and Multiplexer".to_owned()
    } else if combined.contains("token")
        || combined.contains("kv-cache")
        || combined.contains("fts5")
    {
        "Token Optimization".to_owned()
    } else {
        default_domain.to_owned()
    }
}

fn default_owner_for_domain(domain: &str) -> &'static str {
    match domain {
        "Terminal and Multiplexer" => "srx-pty",
        "Editor and UI" => "srx-ui",
        "Multi-Agent Orchestration" => "srx-kernel",
        "Token Optimization" => "srx-agent",
        "Auth and Provider Routing" => "srx-llm",
        "Security and Sandboxing" => "srx-sandbox",
        "Verification and Oracle" => "srx-verify",
        "VCS and Worktrees" => "srx-vcs",
        "Local LLM and Compute" => "srx-llm",
        "Collaboration and CRDT" => "srx-collab",
        "Voice and Accessibility" => "srx-voice",
        "Skills and Specs" => "srx-agent",
        "Database and Telemetry" => "srx-telemetry",
        "Surfaces and Packaging" => "srx-ui",
        _ => "unassigned",
    }
}

fn extract_owner_token(text: &str) -> Option<String> {
    for owner in KNOWN_OWNERS {
        if text.contains(owner) {
            return Some((*owner).to_owned());
        }
    }
    None
}

fn extract_md_link_target(text: &str) -> Option<String> {
    let start = text.find("](")?;
    let rest = &text[start + 2..];
    let end = rest.find(')')?;
    Some(rest[..end].trim().to_owned())
}

fn normalize_spec_ref(target: &str) -> String {
    if let Some(rest) = target.strip_prefix("./") {
        format!("features/{rest}")
    } else if let Some(rest) = target.strip_prefix("../") {
        rest.to_owned()
    } else {
        target.to_owned()
    }
}

fn priority_for_tier(tier: PollTier) -> String {
    match tier {
        PollTier::Tier1Submodule | PollTier::Tier2Supersede => "high".to_owned(),
        PollTier::Tier3Foundation => "medium".to_owned(),
        PollTier::Tier4Interop | PollTier::None => "low".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_dossier_paths_discovers_readmes_and_rejects_symlink_root() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-track-extract-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(dir.join("alpha")) {
            panic!("mkdir failed: {e}");
        }
        if let Err(e) = fs::write(dir.join("alpha/README.md"), b"# Alpha\n") {
            panic!("write failed: {e}");
        }
        let found = match collect_dossier_paths(&dir) {
            Ok(p) => p,
            Err(e) => panic!("collect failed: {e}"),
        };
        assert_eq!(found, vec![dir.join("alpha/README.md")]);

        let missing = dir.join("missing");
        assert_eq!(collect_dossier_paths(&missing), Ok(Vec::new()));

        #[cfg(unix)]
        {
            let link = dir.join("link-design");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(collect_dossier_paths(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
