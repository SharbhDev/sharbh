use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DossierStats {
    pub total: usize,
    pub supersede: usize,
    pub foundation: usize,
    pub interop: usize,
    pub disqualified: usize,
    pub missing_verdict_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoadmapStats {
    pub v010: usize,
    pub v020: usize,
    pub v030: usize,
    pub v040: usize,
    pub total: usize,
    pub self_host_checkpoint: usize,
}

/// One graduated crate entry read from optional `.srx/graduated.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraduatedCrate {
    pub crate_name: String,
    pub ring: Option<String>,
}

impl RoadmapStats {
    pub fn partition_label(&self) -> String {
        format!(
            "{} + {} + {} + {} = {}",
            self.v010, self.v020, self.v030, self.v040, self.total
        )
    }

    /// Computes the expected post-`M3` partition after subtracting graduated crates
    /// listed in `.srx/graduated.toml`. Returns `None` when no crate has graduated.
    pub fn graduated_partition(&self, graduated: &[GraduatedCrate]) -> Option<(usize, String)> {
        if graduated.is_empty() {
            return None;
        }
        let mut v010 = self.v010;
        let mut v020 = self.v020;
        let mut v030 = self.v030;
        let mut v040 = self.v040;
        for entry in graduated {
            match entry.ring.as_deref() {
                Some("L1") | Some("v0.2.0") | Some("v020") => v020 = v020.saturating_sub(1),
                Some("L2") | Some("L3") | Some("v0.3.0") | Some("v030") => {
                    v030 = v030.saturating_sub(1);
                }
                Some("L4") | Some("v0.4.0") | Some("v040") => v040 = v040.saturating_sub(1),
                _ => v010 = v010.saturating_sub(1),
            }
        }
        let new_total = v010 + v020 + v030 + v040;
        Some((
            new_total,
            format!("{v010} + {v020} + {v030} + {v040} = {new_total}"),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdrEntry {
    pub id: String,
    pub filename: String,
    pub title: String,
    pub status: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipleEntry {
    pub id: String,
    pub filename: String,
    pub title: String,
    pub precedence: String,
    pub status: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorEntry {
    pub stem: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitchReleaseFacts {
    pub tag: String,
    pub sha256sums_digest: String,
    pub pptx_file: String,
    pub pdf_file: String,
    pub narration_source: Option<String>,
    pub video_mp4: String,
    pub audio_m4a: String,
    pub audio_opus: String,
    pub captions_vtt: String,
    pub poster_png: String,
    pub github_video_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RepoFacts {
    pub version: String,
    pub workspace_members: Vec<String>,
    pub dossiers: DossierStats,
    pub roadmap: RoadmapStats,
    pub spec_count: usize,
    pub adrs: Vec<AdrEntry>,
    pub principles: Vec<PrincipleEntry>,
    pub doors: Vec<DoorEntry>,
    pub feature_doc_count: usize,
    pub subsystem_spec_count: usize,
    pub paper_count: usize,
    pub topic_brief_count: usize,
    pub scripts: Vec<String>,
    pub tokens: Option<Result<crate::tokens::BrandTokens, Vec<crate::tokens::TokenError>>>,
    pub narrative:
        Option<Result<crate::narrative::NarrativeLedger, Vec<crate::narrative::NarrativeError>>>,
    pub features_catalog:
        Option<Result<crate::features::FeatureCatalog, Vec<crate::features::CatalogError>>>,
    pub pitch_release: Option<PitchReleaseFacts>,
    pub graduated_crates: Vec<GraduatedCrate>,
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn is_regular_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

pub fn scan_repo(root: &Path) -> io::Result<RepoFacts> {
    let version = read_trimmed(&root.join("VERSION"))?;
    let workspace_members = parse_workspace_members(root)?;
    let dossiers = scan_dossiers(root)?;
    let roadmap = parse_roadmap(root)?;
    let spec_count = count_md_excluding_readme(&root.join("specs"))?;
    let adrs = scan_adrs(root)?;
    let principles = scan_principles(root)?;
    let doors = scan_doors(root)?;
    let (feature_doc_count, subsystem_spec_count) = scan_features(root)?;
    let paper_count = count_papers(root)?;
    let topic_brief_count = count_research_briefs(&root.join("research"))?;
    let scripts = scan_scripts(root)?;
    let tokens_path = root.join("brand/tokens.toml");
    let tokens = if is_regular_file(&tokens_path) {
        let raw = crate::read_regular_utf8_capped(&tokens_path, crate::MAX_DOC_FILE_BYTES)?;
        let themes_dir = root.join("brand/themes");
        let mut theme_entries: Vec<(String, String)> = Vec::new();
        if is_regular_dir(&themes_dir) {
            let mut paths = Vec::new();
            for entry in fs::read_dir(&themes_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if is_regular_file(&path)
                    && path.extension().and_then(|e| e.to_str()) == Some("toml")
                {
                    paths.push(path);
                }
            }
            paths.sort();
            for path in paths {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let content = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
                theme_entries.push((rel, content));
            }
        }
        let theme_refs: Vec<(&str, &str)> = theme_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        Some(crate::tokens::parse_brand_tokens(&raw, &theme_refs))
    } else {
        None
    };

    let narrative_path = root.join("brand/narrative.yaml");
    let narrative = if is_regular_file(&narrative_path) {
        let raw = crate::read_regular_utf8_capped(&narrative_path, crate::MAX_DOC_FILE_BYTES)?;
        Some(crate::narrative::parse_narrative_yaml(&raw))
    } else {
        None
    };

    let catalog_path = root.join(crate::features::CATALOG_REL_PATH);
    let features_catalog = if is_regular_file(&catalog_path) {
        let raw = crate::read_regular_utf8_capped(&catalog_path, crate::MAX_DOC_FILE_BYTES)?;
        Some(crate::features::parse_catalog_yaml(&raw))
    } else {
        None
    };

    let pitch_release = scan_pitch_release(root)?;
    let graduated_crates = scan_graduated_crates(root)?;

    Ok(RepoFacts {
        version,
        workspace_members,
        dossiers,
        roadmap,
        spec_count,
        adrs,
        principles,
        doors,
        feature_doc_count,
        subsystem_spec_count,
        paper_count,
        topic_brief_count,
        scripts,
        tokens,
        narrative,
        features_catalog,
        pitch_release,
        graduated_crates,
    })
}

fn scan_graduated_crates(root: &Path) -> io::Result<Vec<GraduatedCrate>> {
    let path = root.join(".srx/graduated.toml");
    if !is_regular_file(&path) {
        return Ok(Vec::new());
    }
    let raw = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
    let mut out = Vec::new();
    let mut current: Option<GraduatedCrate> = None;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[graduated]]" {
            if let Some(entry) = current.take()
                && !entry.crate_name.is_empty()
            {
                out.push(entry);
            }
            current = Some(GraduatedCrate {
                crate_name: String::new(),
                ring: None,
            });
            continue;
        }
        if let Some(ref mut entry) = current
            && let Some((k, v)) = trimmed.split_once('=')
        {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            match key {
                "crate_name" | "name" => entry.crate_name = val.to_owned(),
                "ring" if !val.is_empty() => entry.ring = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    if let Some(entry) = current.take()
        && !entry.crate_name.is_empty()
    {
        out.push(entry);
    }
    Ok(out)
}

fn scan_pitch_release(root: &Path) -> io::Result<Option<PitchReleaseFacts>> {
    let path = root.join("pitch/release.yaml");
    if !is_regular_file(&path) {
        return Ok(None);
    }
    let raw = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
    let get = |key: &str| -> Option<String> {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(key)
                && let Some(val) = rest.strip_prefix(':')
            {
                let clean = val.trim().trim_matches('"').trim_matches('\'').trim();
                if !clean.is_empty() {
                    return Some(clean.to_owned());
                }
            }
        }
        None
    };
    let (
        Some(tag),
        Some(sha256sums_digest),
        Some(pptx_file),
        Some(pdf_file),
        Some(video_mp4),
        Some(audio_m4a),
        Some(audio_opus),
        Some(captions_vtt),
        Some(poster_png),
    ) = (
        get("tag"),
        get("sha256sums_digest"),
        get("pptx_file"),
        get("pdf_file"),
        get("video_mp4"),
        get("audio_m4a"),
        get("audio_opus"),
        get("captions_vtt"),
        get("poster_png"),
    )
    else {
        return Ok(None);
    };
    Ok(Some(PitchReleaseFacts {
        tag,
        sha256sums_digest,
        pptx_file,
        pdf_file,
        narration_source: get("narration_source"),
        video_mp4,
        audio_m4a,
        audio_opus,
        captions_vtt,
        poster_png,
        github_video_url: get("github_video_url"),
    }))
}

fn read_trimmed(path: &Path) -> io::Result<String> {
    let content = crate::read_regular_utf8_capped(path, crate::MAX_DOC_FILE_BYTES)?;
    Ok(content.trim().to_owned())
}

fn parse_workspace_members(root: &Path) -> io::Result<Vec<String>> {
    let path = root.join("Cargo.toml");
    if !is_regular_file(&path) {
        return Ok(Vec::new());
    }
    let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_workspace = trimmed == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if trimmed.starts_with("members") {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                let rhs = rhs.trim();
                extract_quoted_items(rhs, &mut members);
                in_members = !rhs.contains(']');
            }
            continue;
        }
        if in_members {
            extract_quoted_items(trimmed, &mut members);
            if trimmed.contains(']') {
                in_members = false;
            }
        }
    }
    Ok(members)
}

fn extract_quoted_items(s: &str, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('"') {
            out.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
}

fn scan_dossiers(root: &Path) -> io::Result<DossierStats> {
    let design_dir = root.join("dossiers");
    let mut paths: Vec<PathBuf> = Vec::new();
    if is_regular_dir(&design_dir) {
        for entry in fs::read_dir(&design_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_symlink() {
                continue;
            }
            let p = entry.path();
            if is_regular_dir(&p) {
                let readme = p.join("README.md");
                if is_regular_file(&readme) {
                    paths.push(readme);
                }
            }
        }
    }
    paths.sort();

    let mut stats = DossierStats {
        total: paths.len(),
        supersede: 0,
        foundation: 0,
        interop: 0,
        disqualified: 0,
        missing_verdict_paths: Vec::new(),
    };

    for path in paths {
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
        match extract_verdict(&text) {
            Some("Supersede") => stats.supersede += 1,
            Some("Foundation") => stats.foundation += 1,
            Some("Interop") => stats.interop += 1,
            Some("Disqualified") => stats.disqualified += 1,
            _ => {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                stats.missing_verdict_paths.push(rel);
            }
        }
    }
    Ok(stats)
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

fn parse_roadmap(root: &Path) -> io::Result<RoadmapStats> {
    let text = crate::read_regular_utf8_capped(
        &root.join("design/roadmap.md"),
        crate::MAX_DOC_FILE_BYTES,
    )?;
    let mut stats = RoadmapStats {
        v010: 0,
        v020: 0,
        v030: 0,
        v040: 0,
        total: 0,
        self_host_checkpoint: 0,
    };
    let mut in_section_3 = false;
    let mut running_v010 = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 3.") {
            in_section_3 = true;
            continue;
        }
        if in_section_3 && (trimmed.starts_with("## ") || trimmed.starts_with("### ")) {
            break;
        }
        if !in_section_3 || !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }
        let rel = cols[1];
        let checkpoint = cols[2];
        let count_str = cols[3].trim_matches(|c: char| !c.is_ascii_digit());
        let Ok(count) = count_str.parse::<usize>() else {
            continue;
        };
        if rel.contains("v0.1.0") {
            stats.v010 += count;
            running_v010 += count;
            if checkpoint.contains("0C") {
                stats.self_host_checkpoint = running_v010;
            }
        } else if rel.contains("v0.2.0") {
            stats.v020 += count;
        } else if rel.contains("v0.3.0") {
            stats.v030 += count;
        } else if rel.contains("v0.4.0") {
            stats.v040 += count;
        }
    }

    stats.total = stats.v010 + stats.v020 + stats.v030 + stats.v040;
    Ok(stats)
}

fn count_md_excluding_readme(dir: &Path) -> io::Result<usize> {
    if !is_regular_dir(dir) {
        return Ok(0);
    }
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if is_regular_file(&path)
            && path.extension().and_then(|e| e.to_str()) == Some("md")
            && path.file_name().and_then(|n| n.to_str()) != Some("README.md")
        {
            count += 1;
        }
    }
    Ok(count)
}

fn scan_features(root: &Path) -> io::Result<(usize, usize)> {
    let dir = root.join("features");
    if !is_regular_dir(&dir) {
        return Ok((0, 0));
    }
    let mut total = 0;
    let mut subsystem = 0;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if !is_regular_file(&path) || path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "README.md" {
            continue;
        }
        total += 1;
        if name != "matrix.md"
            && name != "wishlist.md"
            && name != "unified.md"
            && name != "freeze.md"
        {
            subsystem += 1;
        }
    }
    Ok((total, subsystem))
}

fn scan_adrs(root: &Path) -> io::Result<Vec<AdrEntry>> {
    let dir = root.join("adr");
    let mut entries = Vec::new();
    if !is_regular_dir(&dir) {
        return Ok(entries);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if !is_regular_file(&path) || path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some("README.md") | None => continue,
            Some(n) => n.to_owned(),
        };
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
        let (id, title) = parse_adr_heading(&text, &filename);
        let status = parse_meta_value(&text, "Status:").unwrap_or_else(|| "Accepted".to_owned());
        let scope = parse_meta_value(&text, "Scope:").unwrap_or_default();
        entries.push(AdrEntry {
            id,
            filename,
            title,
            status,
            scope,
        });
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(entries)
}

fn scan_principles(root: &Path) -> io::Result<Vec<PrincipleEntry>> {
    let dir = root.join("principles");
    let mut entries = Vec::new();
    if !is_regular_dir(&dir) {
        return Ok(entries);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if !is_regular_file(&path) || path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some("README.md") | None => continue,
            Some(n) => n.to_owned(),
        };
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
        let (id, title) = parse_adr_heading(&text, &filename);
        let precedence = parse_meta_value(&text, "Precedence:").unwrap_or_default();
        let status = parse_meta_value(&text, "Status:").unwrap_or_else(|| "Normative".to_owned());
        let scope = parse_meta_value(&text, "Scope:").unwrap_or_default();
        entries.push(PrincipleEntry {
            id,
            filename,
            title,
            precedence,
            status,
            scope,
        });
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(entries)
}

fn parse_adr_heading(text: &str, fallback: &str) -> (String, String) {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some((id, title)) = rest.split_once(':') {
                return (id.trim().to_owned(), title.trim().to_owned());
            }
            return (rest.trim().to_owned(), String::new());
        }
    }
    (fallback.to_owned(), String::new())
}

fn parse_meta_value(text: &str, key: &str) -> Option<String> {
    let needle = format!("**{key}**");
    for line in text.lines().take(20) {
        if let Some((_, rhs)) = line.split_once(&needle) {
            return Some(rhs.trim().to_owned());
        }
    }
    None
}

fn count_research_briefs(dir: &Path) -> io::Result<usize> {
    if !is_regular_dir(dir) {
        return Ok(0);
    }
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if is_regular_file(&path)
            && path.extension().and_then(|e| e.to_str()) == Some("md")
            && !matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("README.md" | "protocol.md")
            )
        {
            count += 1;
        }
    }
    Ok(count)
}

fn count_papers(root: &Path) -> io::Result<usize> {
    let catalog_yaml = root.join("research/catalog.yaml");
    if is_regular_file(&catalog_yaml) {
        let text = crate::read_regular_utf8_capped(&catalog_yaml, crate::MAX_DOC_FILE_BYTES)?;
        let mut in_papers = false;
        let mut count = 0;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "papers:" || trimmed.starts_with("\"papers\"") {
                in_papers = true;
                continue;
            }
            if in_papers && (trimmed == "rejected:" || trimmed.starts_with("\"rejected\"")) {
                break;
            }
            if in_papers
                && (trimmed.starts_with("- canonical_id:")
                    || trimmed.starts_with("canonical_id:")
                    || trimmed.starts_with("\"canonical_id\":"))
            {
                count += 1;
            }
        }
        return Ok(count);
    }
    let catalog = root.join("research/catalog.json");
    if is_regular_file(&catalog) {
        let text = crate::read_regular_utf8_capped(&catalog, crate::MAX_DOC_FILE_BYTES)?;
        let mut in_papers = false;
        let mut count = 0;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"papers\"") {
                in_papers = true;
                continue;
            }
            if in_papers && trimmed.starts_with("\"rejected\"") {
                break;
            }
            if in_papers && trimmed.starts_with("\"canonical_id\":") {
                count += 1;
            }
        }
        return Ok(count);
    }
    let papers_yaml = root.join("research/papers.yaml");
    if is_regular_file(&papers_yaml) {
        let text = crate::read_regular_utf8_capped(&papers_yaml, crate::MAX_DOC_FILE_BYTES)?;
        let mut count = 0;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("- id:") || trimmed.starts_with("id:") {
                count += 1;
            }
        }
        return Ok(count);
    }
    let legacy = root.join("research/papers.json");
    if !is_regular_file(&legacy) {
        return Ok(0);
    }
    let text = crate::read_regular_utf8_capped(&legacy, crate::MAX_DOC_FILE_BYTES)?;
    let mut count = 0;
    for line in text.lines() {
        if line.trim_start().starts_with("\"id\":") {
            count += 1;
        }
    }
    Ok(count)
}

fn scan_scripts(root: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    let dir = root.join("scripts");
    if is_regular_dir(&dir) {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_symlink() {
                continue;
            }
            let path = entry.path();
            if !is_regular_file(&path) {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "README.md" {
                continue;
            }
            if name.ends_with(".wxs") {
                out.push(name.to_owned());
            }
        }
    }
    if is_regular_file(&root.join("tools/srx-xtask/Cargo.toml")) {
        out.push("tools/srx-xtask".to_owned());
    }
    out.sort();
    Ok(out)
}

fn scan_doors(root: &Path) -> io::Result<Vec<DoorEntry>> {
    let dir = root.join(".agents/doors");
    if !is_regular_dir(&dir) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if !is_regular_file(&path) || path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let raw = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
        let description = parse_door_description(&raw);
        out.push(DoorEntry {
            stem: stem.to_owned(),
            description,
        });
    }
    out.sort_by(|a, b| a.stem.cmp(&b.stem));
    Ok(out)
}

fn parse_door_description(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let Some(rest) = normalized.strip_prefix("---\n") else {
        return String::new();
    };
    let Some((frontmatter, _)) = rest.split_once("\n---\n") else {
        return String::new();
    };
    for line in frontmatter.lines() {
        if let Some(val) = line.strip_prefix("description:") {
            let trimmed = val.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    trimmed
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                .unwrap_or(trimmed);
            return unquoted.to_owned();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-docgen-scan-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn read_trimmed_reads_regular_version_file() {
        let dir = unique_tmp_dir("regular-ver");
        let p = dir.join("VERSION");
        let _ = fs::write(&p, "0.1.0\n");

        let res = read_trimmed(&p);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(res.ok().as_deref(), Some("0.1.0"));
    }

    #[cfg(unix)]
    #[test]
    fn read_trimmed_rejects_symlink_version_file() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink-ver");
        let real = dir.join("real.txt");
        let _ = fs::write(&real, "0.1.0\n");
        let link = dir.join("VERSION");
        let _ = symlink(&real, &link);

        let res = read_trimmed(&link);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err(), "expected symlinked VERSION to be rejected");
    }

    #[cfg(unix)]
    #[test]
    fn count_papers_skips_symlinked_catalog() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink-cat");
        let research = dir.join("research");
        let _ = fs::create_dir_all(&research);
        let real = dir.join("real.yaml");
        let _ = fs::write(&real, "papers:\n  - canonical_id: p1\n");
        let _ = symlink(&real, research.join("catalog.yaml"));

        let res = count_papers(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(res.ok(), Some(0));
    }
}
