use crate::render::{
    SYNC_END_PREFIX, SYNC_START_PREFIX, parse_marker_id, render_block, strip_frontmatter,
    update_fence,
};
use crate::scan::RepoFacts;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

impl Violation {
    pub(crate) fn error(file: String, line: usize, code: &'static str, message: String) -> Self {
        Self {
            file,
            line,
            severity: Severity::Error,
            code,
            message,
        }
    }
}

const SKIP_DIRS: &[&str] = &[
    ".git", "target", "dist", "shulni", "prangri", "mandrh", "gateway", "hub", "catalog", "apps",
    "plan",
];

const MAX_WALK_DEPTH: usize = 64;
const MAX_WALK_ENTRIES: usize = 32_768;

fn open_real_dir_entries(dir: &Path) -> io::Result<Option<fs::ReadDir>> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing symlinked directory '{}'", dir.display()),
        )),
        Ok(meta) if !meta.file_type().is_dir() => Ok(None),
        Ok(_) => fs::read_dir(dir).map(Some),
    }
}

const PUBLIC_DOCS: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "SUPPORT.md",
    "SECURITY.md",
    "GOVERNANCE.md",
    "MAINTAINERS.md",
    "CONDUCT.md",
    "pitch/README.md",
];

const STYLE_STRICT_DOCS: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "SUPPORT.md",
    "SECURITY.md",
    "GOVERNANCE.md",
    "MAINTAINERS.md",
    "CONDUCT.md",
    "DEFERRED.md",
    "design/README.md",
    "dossiers/README.md",
    "adr/README.md",
    "specs/README.md",
    "features/README.md",
    "journeys/README.md",
    "research/README.md",
    "scripts/README.md",
    "brand/DESIGN.md",
    "brand/ICONOGRAPHY.md",
    "brand/VOICE.md",
    "design/linkedin.md",
    "pitch/README.md",
    "learn/troubleshooting.md",
    "learn/cookbook-wrap.md",
];

const HEADER_DIRS: &[&str] = &[
    "app",
    "design",
    "dossiers",
    "brand",
    "specs",
    "adr",
    "features",
    "journeys",
    "research",
    "principles",
    "learn",
    "pitch",
];

pub fn check_repo(root: &Path, facts: &RepoFacts) -> io::Result<Vec<Violation>> {
    let mut violations = Vec::new();
    let mut heading_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();

    // 1. Dossier verdict integrity.
    for missing in &facts.dossiers.missing_verdict_paths {
        violations.push(Violation::error(
            missing.clone(),
            1,
            "DOSSIER_VERDICT",
            "Missing canonical verdict (Supersede, Foundation, Interop, or Disqualified)."
                .to_owned(),
        ));
    }

    // 1b. Enforce strict SemVer format in VERSION and manifest parity across workspace + standalone crates.
    check_version_format(&facts.version, &mut violations);
    check_crate_versions(root, &facts.version, &mut violations)?;

    // 1b2. Enforce pure-Rust tooling (no shell or PowerShell scripts under scripts/).
    check_no_shell_scripts(root, &mut violations)?;

    // 1b3. Enforce sequential 4-digit ADR filename and heading numbering.
    check_adr_numbering(facts, &mut violations);

    // 1b4. Enforce single-word principle filenames, sequential P-NN IDs, and Rank precedence.
    check_principle_numbering(facts, &mut violations);

    // 1b5. Enforce principle mandatory sections, gate statuses, evidence rows, and DEF refs.
    check_principles_structure(root, facts, &mut violations)?;

    // 1b6. Enforce that every top-level design/*.md file is indexed in design/README.md.
    check_design_index(root, &mut violations)?;

    // 1b7. Enforce single-word filenames and index linkage in features/*.md.
    check_features_index(root, &mut violations)?;

    // 1c. Load project STE-100 glossary (falls back to built-in defaults on error).
    let glossary = match crate::glossary::load_glossary(root) {
        Ok(g) => g,
        Err(msg) => {
            violations.push(Violation::error(
                ".srx/ste-glossary.toml".to_owned(),
                1,
                "GLOSSARY_PARSE",
                msg,
            ));
            crate::glossary::SteGlossary::default()
        }
    };

    // 1d. Brand design-token validation, generated artifact parity, and SVG/MD hex checks.
    check_brand_tokens(root, facts, &mut violations)?;

    // 1e. Canonical narrative ledger validation and stale-claim enforcement.
    check_narrative(root, facts, &mut violations)?;

    // 1f. Feature catalog parser, coverage ratchet, and built_today evidence check.
    check_features_catalog(root, facts, &mut violations)?;

    // 2. Check all authored markdown files for sync blocks, headers, links, Mermaid, arXiv, style.
    let all_md = collect_markdown_files(root)?;
    for path in all_md {
        let rel = rel_path(root, &path);
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;

        check_sync_blocks(&rel, &text, facts, &mut violations);

        if is_partition_checked_doc(&rel) {
            check_roadmap_partition_drift(&rel, &text, facts, &mut violations);
        }

        if is_header_required(&rel) {
            check_header(&rel, &text, &facts.version, &mut violations);
        }

        if is_core_doc(&rel) {
            check_links_and_anchors(
                root,
                &path,
                &rel,
                &text,
                &mut heading_cache,
                &mut violations,
            );
            check_mermaid(&rel, &text, &mut violations);
            check_bare_arxiv(&rel, &text, &mut violations);
        }

        if PUBLIC_DOCS.contains(&rel.as_str()) {
            check_public_jargon(&rel, &text, &mut violations);
        } else if is_investor_surface(&rel) {
            check_pitch_solicitation(&rel, &text, &mut violations);
        }

        if PUBLIC_DOCS.contains(&rel.as_str())
            || rel.starts_with("brand/")
            || rel == "TRADEMARKS.md"
        {
            check_public_ascii_author(&rel, &text, &mut violations);
        }

        if STYLE_STRICT_DOCS.contains(&rel.as_str())
            || rel.starts_with("principles/")
            || rel == "design/principles.md"
        {
            check_forbidden_style(&rel, &text, &glossary, &mut violations);
        }

        check_workbench_retired_tokens(&rel, &text, &mut violations);

        if rel == "DEFERRED.md" {
            let (_report, issues) = crate::deferred::parse_deferred_md(&text);
            for issue in issues {
                violations.push(Violation::error(
                    rel.clone(),
                    issue.line,
                    "DEFERRED_FORMAT",
                    issue.message,
                ));
            }
        }
    }

    violations.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.line.cmp(&b.line)));
    Ok(violations)
}

fn check_features_index(root: &Path, out: &mut Vec<Violation>) -> io::Result<()> {
    let dir = root.join("features");
    let Some(entries) = open_real_dir_entries(&dir)? else {
        return Ok(());
    };
    let index_path = dir.join("README.md");
    let index_text = match crate::read_regular_utf8_capped(&index_path, crate::MAX_DOC_FILE_BYTES) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries.take(MAX_WALK_ENTRIES) {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "README.md" || !name.ends_with(".md") {
            continue;
        }
        let stem = name.trim_end_matches(".md");
        if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_lowercase()) {
            out.push(Violation::error(
                format!("features/{name}"),
                1,
                "FEATURE_FILENAME",
                format!("Feature file 'features/{name}' must use a single lowercase ASCII word."),
            ));
        }
        files.push(name.to_owned());
    }
    files.sort();
    for name in files {
        let needle = format!("(./{name})");
        if !index_text.contains(&needle) {
            out.push(Violation::error(
                "features/README.md".to_owned(),
                1,
                "FEATURE_INDEX_MISSING",
                format!(
                    "Feature document 'features/{name}' is not linked as '{needle}' in 'features/README.md'."
                ),
            ));
        }
    }
    Ok(())
}

fn check_features_catalog(
    root: &Path,
    facts: &RepoFacts,
    out: &mut Vec<Violation>,
) -> io::Result<()> {
    let Some(res) = facts.features_catalog.as_ref() else {
        if root.join("features/README.md").is_file() {
            out.push(Violation::error(
                crate::features::CATALOG_REL_PATH.to_owned(),
                1,
                "CATALOG_MISSING_FILE",
                "Missing required canonical catalog file 'features/catalog.yaml'.".to_owned(),
            ));
        }
        return Ok(());
    };
    let errs = match res {
        Ok(catalog) => crate::features::validate_catalog(root, facts, catalog)?,
        Err(parse_errs) => parse_errs.clone(),
    };
    for e in errs {
        out.push(Violation {
            file: e.file,
            line: e.line,
            severity: e.severity,
            code: e.code,
            message: e.message,
        });
    }
    Ok(())
}

fn check_narrative(root: &Path, facts: &RepoFacts, out: &mut Vec<Violation>) -> io::Result<()> {
    let Some(res) = facts.narrative.as_ref() else {
        return Ok(());
    };
    let ledger = match res {
        Ok(l) => l,
        Err(errs) => {
            for e in errs {
                out.push(Violation {
                    file: e.file.clone(),
                    line: e.line,
                    severity: e.severity,
                    code: e.code,
                    message: e.message.clone(),
                });
            }
            return Ok(());
        }
    };
    for e in crate::narrative::validate_narrative(ledger, &facts.version) {
        out.push(Violation {
            file: e.file,
            line: e.line,
            severity: e.severity,
            code: e.code,
            message: e.message,
        });
    }
    let mut stale_targets: Vec<String> = vec![
        "README.md".to_owned(),
        "design/gtm.md".to_owned(),
        "design/business.md".to_owned(),
        "design/venture.md".to_owned(),
        "features/catalog.yaml".to_owned(),
    ];
    let features_dir = root.join("features");
    if let Some(entries) = open_real_dir_entries(&features_dir)? {
        let mut feat_files = Vec::new();
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(".md")
                && name != "unified.md"
            {
                feat_files.push(format!("features/{name}"));
            }
        }
        feat_files.sort();
        stale_targets.extend(feat_files);
    }
    for rel in stale_targets {
        let p = root.join(&rel);
        if !p.is_file() {
            continue;
        }
        let text = crate::read_regular_utf8_capped(&p, crate::MAX_DOC_FILE_BYTES)?;
        for (idx, line) in text.lines().enumerate() {
            for stale in &ledger.lint_rules.banned_stale_claims {
                if line.contains(stale.as_str()) {
                    out.push(Violation::error(
                        rel.clone(),
                        idx + 1,
                        "NARRATIVE_STALE_CLAIM",
                        format!("Stale claim '{stale}' found; sync from canonical facts."),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Opt-in maintainer audit checking cross-links inside local Track B wing submodules (ADR-0009).
pub fn check_trinity_links(root: &Path) -> io::Result<Vec<Violation>> {
    let mut violations = Vec::new();
    for wing in ["shulni/README.md", "prangri/README.md", "mandrh/README.md"] {
        let path = root.join(wing);
        if !path.is_file() {
            continue;
        }
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;
        if !text.contains("https://sharbh.dev/") {
            violations.push(Violation::error(
                wing.to_owned(),
                1,
                "TRINITY_CROSS_LINK",
                "Expected cross-link to 'https://sharbh.dev/' in sibling README.".to_owned(),
            ));
        }
    }
    Ok(violations)
}

fn check_brand_tokens(root: &Path, facts: &RepoFacts, out: &mut Vec<Violation>) -> io::Result<()> {
    let Some(tokens_res) = facts.tokens.as_ref() else {
        return Ok(());
    };
    let tokens = match tokens_res {
        Ok(t) => t,
        Err(errs) => {
            for e in errs {
                out.push(Violation::error(
                    e.file.clone(),
                    e.line,
                    e.code,
                    e.message.clone(),
                ));
            }
            return Ok(());
        }
    };

    for diag in &tokens.diagnostics {
        out.push(Violation {
            file: diag.file.clone(),
            line: diag.line,
            severity: diag.severity,
            code: diag.code,
            message: diag.message.clone(),
        });
    }

    match crate::tokens::audit_sbc_quantized_tokens(tokens) {
        Ok(report) => {
            for diag in report
                .rgb565_diagnostics
                .iter()
                .chain(report.c8_diagnostics.iter())
            {
                if diag.severity == Severity::Error {
                    out.push(Violation {
                        file: diag.file.clone(),
                        line: diag.line,
                        severity: diag.severity,
                        code: diag.code,
                        message: diag.message.clone(),
                    });
                }
            }
        }
        Err(msg) => out.push(Violation::error(
            "brand/tokens.toml".to_owned(),
            1,
            "SBC_QUANT_AUDIT",
            msg,
        )),
    }

    // Check brand/generated/tokens.rs parity.
    let gen_rs_path = root.join("brand/generated/tokens.rs");
    let expected_rs = tokens.render_tokens_rs();
    match crate::read_regular_utf8_capped(&gen_rs_path, crate::MAX_DOC_FILE_BYTES) {
        Ok(actual) if actual == expected_rs => {}
        _ => out.push(Violation::error(
            "brand/generated/tokens.rs".to_owned(),
            1,
            "GENERATED_DRIFT",
            "brand/generated/tokens.rs is stale or missing. Run `cargo xtask docs sync`."
                .to_owned(),
        )),
    }

    // Check brand/DESIGN.md front matter parity.
    let design_md_path = root.join("brand/DESIGN.md");
    match fs::symlink_metadata(&design_md_path) {
        Ok(_) => {
            let text = crate::read_regular_utf8_capped(&design_md_path, crate::MAX_DOC_FILE_BYTES)?;
            let (_updated, drifted) = crate::render::sync_design_frontmatter(&text, facts);
            if drifted {
                out.push(Violation::error(
                    "brand/DESIGN.md".to_owned(),
                    1,
                    "DESIGN_FRONTMATTER_DRIFT",
                    "brand/DESIGN.md YAML front matter is stale or missing. Run `cargo xtask docs sync`."
                        .to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    // Scan brand/*.md (non-fenced, excluding YAML front matter) and brand/assets/*.svg for unknown #RRGGBB hexes.
    let known = tokens.all_known_hexes();
    let brand_dir = root.join("brand");
    if let Some(entries) = open_real_dir_entries(&brand_dir)? {
        let mut md_files = Vec::new();
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("md") {
                md_files.push(path);
            }
        }
        md_files.sort();
        for md_path in md_files {
            let rel = rel_path(root, &md_path);
            let text = crate::read_regular_utf8_capped(&md_path, crate::MAX_DOC_FILE_BYTES)?;
            let (skipped, body) = strip_frontmatter(&text);
            let mut in_fence = false;
            let mut fence_marker = String::new();
            for (idx, line) in body.lines().enumerate() {
                if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
                    continue;
                }
                scan_line_hex_drift(&rel, skipped + idx + 1, line, &known, out);
            }
        }
    }

    let brand_generated_svgs = crate::load_brand_generated_svgs(root)?;
    for &ui_svg in crate::UI_DIAGRAM_SVGS {
        if brand_generated_svgs.contains(ui_svg) {
            out.push(Violation::error(
                ui_svg.to_owned(),
                1,
                "OWNERSHIP_CONFLICT",
                "UI diagram SVG owned by srx-docgen cannot appear under brand/manifest.yaml generated:."
                    .to_owned(),
            ));
        }
    }

    let assets_dir = root.join("brand/assets");
    if let Some(entries) = open_real_dir_entries(&assets_dir)? {
        let mut svgs = Vec::new();
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("svg") {
                svgs.push(path);
            }
        }
        svgs.sort();
        for svg_path in svgs {
            let rel = rel_path(root, &svg_path);
            if brand_generated_svgs.contains(&rel)
                && !crate::UI_DIAGRAM_SVGS.contains(&rel.as_str())
            {
                continue;
            }
            let text = crate::read_regular_utf8_capped(&svg_path, crate::MAX_DOC_FILE_BYTES)?;
            let (_updated, svg_drifted) = tokens.sync_svg_palette_blocks(&text);
            if svg_drifted {
                out.push(Violation::error(
                    rel.clone(),
                    1,
                    "SYNC_DRIFT",
                    "SVG palette sync block is stale. Run `cargo xtask docs sync`.".to_owned(),
                ));
            }
            let svg_known = tokens.svg_known_hexes_for(&rel);
            for (idx, line) in text.lines().enumerate() {
                scan_line_hex_drift(&rel, idx + 1, line, &svg_known, out);
            }
        }
    }

    Ok(())
}

fn scan_line_hex_drift(
    rel: &str,
    line_no: usize,
    line: &str,
    known: &HashSet<String>,
    out: &mut Vec<Violation>,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 6 < bytes.len() {
        if bytes[i] == b'#' {
            let hex_slice = &bytes[i + 1..i + 7];
            let all_hex = hex_slice.iter().all(|b| b.is_ascii_hexdigit());
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + 7 == bytes.len() || !bytes[i + 7].is_ascii_alphanumeric();
            if all_hex && prev_ok && after_ok {
                let candidate = format!("#{}", line[i + 1..i + 7].to_ascii_uppercase());
                let is_diecut_contour =
                    rel.ends_with("sticker-diecut.svg") && candidate == "#EC008C";
                if !known.contains(&candidate) && !is_diecut_contour {
                    out.push(Violation::error(
                        rel.to_owned(),
                        line_no,
                        "TOKEN_DRIFT",
                        format!("Hex color `{candidate}` is not defined in brand/tokens.toml."),
                    ));
                }
                i += 7;
                continue;
            }
        }
        i += 1;
    }
}

fn check_design_index(root: &Path, out: &mut Vec<Violation>) -> io::Result<()> {
    let design_dir = root.join("design");
    let Some(entries) = open_real_dir_entries(&design_dir)? else {
        return Ok(());
    };
    let index_path = design_dir.join("README.md");
    let index_text = match crate::read_regular_utf8_capped(&index_path, crate::MAX_DOC_FILE_BYTES) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries.take(MAX_WALK_ENTRIES) {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "README.md" || !name.ends_with(".md") {
            continue;
        }
        files.push(name.to_owned());
    }
    files.sort();
    for name in files {
        let needle = format!("(./{name})");
        if !index_text.contains(&needle) {
            out.push(Violation::error(
                "design/README.md".to_owned(),
                1,
                "DESIGN_INDEX_MISSING",
                format!(
                    "Design document `design/{name}` is not linked as `{needle}` in `design/README.md`."
                ),
            ));
        }
    }
    Ok(())
}

fn check_no_shell_scripts(root: &Path, out: &mut Vec<Violation>) -> io::Result<()> {
    let dir = root.join("scripts");
    let Some(entries) = open_real_dir_entries(&dir)? else {
        return Ok(());
    };
    let mut forbidden = Vec::new();
    for entry in entries.take(MAX_WALK_ENTRIES) {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".sh") || name.ends_with(".bash") || name.ends_with(".ps1") {
            forbidden.push(format!("scripts/{name}"));
        }
    }
    forbidden.sort();
    for rel in forbidden {
        out.push(Violation::error(
            rel,
            1,
            "SHELL_SCRIPT_FORBIDDEN",
            "Remove shell or PowerShell script from scripts/. Use pure Rust in tools/srx-xtask."
                .to_owned(),
        ));
    }
    Ok(())
}

fn parse_adr_filename_number(filename: &str) -> Option<(String, u32)> {
    let stem = filename.strip_suffix(".md")?;
    let bytes = stem.as_bytes();
    if bytes.len() < 6 || bytes[4] != b'-' {
        return None;
    }
    let prefix = &stem[..4];
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let slug = &stem[5..];
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    let num = prefix.parse::<u32>().ok()?;
    if num == 0 {
        return None;
    }
    Some((prefix.to_owned(), num))
}

fn check_adr_numbering(facts: &RepoFacts, out: &mut Vec<Violation>) {
    let mut seen: HashMap<u32, String> = HashMap::new();
    for adr in &facts.adrs {
        let rel = format!("adr/{}", adr.filename);
        let Some((prefix, num)) = parse_adr_filename_number(&adr.filename) else {
            out.push(Violation::error(
                rel,
                1,
                "ADR_NUMBERING",
                format!(
                    "ADR filename `{}` must match `NNNN-<slug>.md` with 4 digits >= 0001.",
                    adr.filename
                ),
            ));
            continue;
        };
        let expected_id = format!("ADR-{prefix}");
        if adr.id != expected_id {
            out.push(Violation::error(
                rel.clone(),
                1,
                "ADR_NUMBERING",
                format!(
                    "ADR heading ID `{}` does not match filename prefix `{expected_id}`.",
                    adr.id
                ),
            ));
        }
        if let Some(prev) = seen.insert(num, adr.filename.clone()) {
            out.push(Violation::error(
                rel,
                1,
                "ADR_NUMBERING",
                format!("Duplicate ADR number `{prefix}` (also used by `{prev}`)."),
            ));
        }
    }
    if !seen.is_empty() {
        let mut nums: Vec<u32> = seen.keys().copied().collect();
        nums.sort();
        for expected in 1..=(nums.len() as u32) {
            if !seen.contains_key(&expected) {
                out.push(Violation::error(
                    "adr/README.md".to_owned(),
                    1,
                    "ADR_NUMBERING",
                    format!("ADR numbering gap: missing `ADR-{expected:04}`."),
                ));
            }
        }
    }
}

fn is_single_word_md_filename(filename: &str) -> bool {
    let Some(stem) = filename.strip_suffix(".md") else {
        return false;
    };
    !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_lowercase())
}

fn parse_principle_id_number(id: &str) -> Option<u32> {
    let rest = id.strip_prefix("P-")?;
    if rest.len() != 2 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = rest.parse::<u32>().ok()?;
    if num == 0 {
        return None;
    }
    Some(num)
}

fn parse_principle_rank(precedence: &str) -> Option<u8> {
    let prec = precedence.trim();
    let rest = prec.strip_prefix("Rank ")?;
    let first = rest.as_bytes().first()?;
    if !matches!(first, b'1'..=b'4') {
        return None;
    }
    if let Some(next) = rest.as_bytes().get(1)
        && next.is_ascii_alphanumeric()
    {
        return None;
    }
    Some(first - b'0')
}

fn check_principle_numbering(facts: &RepoFacts, out: &mut Vec<Violation>) {
    let mut seen: HashMap<u32, String> = HashMap::new();
    let mut ordered: Vec<(u32, u8, String, String)> = Vec::new();
    for principle in &facts.principles {
        let rel = format!("principles/{}", principle.filename);
        if !is_single_word_md_filename(&principle.filename) {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_FILENAME",
                format!(
                    "Principle filename `{}` must be lowercase single-word ASCII (`^[a-z]+\\.md$`).",
                    principle.filename
                ),
            ));
        }
        let parsed_id = parse_principle_id_number(&principle.id);
        if let Some(num) = parsed_id {
            if let Some(prev) = seen.insert(num, principle.filename.clone()) {
                out.push(Violation::error(
                    rel.clone(),
                    1,
                    "PRINCIPLE_NUMBERING",
                    format!(
                        "Duplicate principle ID `{}` (also used by `{prev}`).",
                        principle.id
                    ),
                ));
            }
        } else {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_NUMBERING",
                format!(
                    "Principle heading ID `{}` must match `P-NN` with 2 digits >= 01.",
                    principle.id
                ),
            ));
        }
        let prec = principle.precedence.trim();
        let parsed_rank = parse_principle_rank(prec);
        if parsed_rank.is_none() {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_PRECEDENCE",
                format!(
                    "Principle `{}` must declare `* **Precedence:** Rank 1..4` (found `{prec}`).",
                    principle.id
                ),
            ));
        }
        if let (Some(num), Some(rank)) = (parsed_id, parsed_rank) {
            ordered.push((num, rank, rel, principle.id.clone()));
        }
    }
    if !seen.is_empty() {
        let mut nums: Vec<u32> = seen.keys().copied().collect();
        nums.sort();
        for expected in 1..=(nums.len() as u32) {
            if !seen.contains_key(&expected) {
                out.push(Violation::error(
                    "principles/README.md".to_owned(),
                    1,
                    "PRINCIPLE_NUMBERING",
                    format!("Principle numbering gap: missing `P-{expected:02}`."),
                ));
            }
        }
    }
    ordered.sort_by_key(|(num, _, _, _)| *num);
    let mut prev: Option<(u8, String)> = None;
    for (_num, rank, rel, id) in ordered {
        if let Some((prev_rank, prev_id)) = &prev
            && *prev_rank > rank
        {
            out.push(Violation::error(
                rel,
                1,
                "PRINCIPLE_RANK_ORDER",
                format!(
                    "Principle `{id}` (Rank {rank}) cannot follow `{prev_id}` (Rank {prev_rank}); ranks must stay monotonic."
                ),
            ));
        }
        prev = Some((rank, id));
    }
}

fn check_principles_structure(
    root: &Path,
    facts: &RepoFacts,
    out: &mut Vec<Violation>,
) -> io::Result<()> {
    if facts.principles.is_empty() {
        return Ok(());
    }
    const REQUIRED_HEADINGS: &[&str] = &[
        "## 1. Normative Rule",
        "## 2. Mechanism and Current Bindings",
        "## 3. Enforcement Gates",
        "## 4. Refused Anti-Patterns",
        "## 5. Trade-Offs and Conflict Precedence",
        "## 6. Evidence Base",
        "### 6.1 Supporting Literature",
        "### 6.2 Counter-Evidence and Limits",
        "## 7. Cross-References",
    ];

    let deferred_path = root.join("DEFERRED.md");
    let (valid_defs, open_defs): (Option<HashSet<String>>, Option<HashSet<String>>) =
        match fs::symlink_metadata(&deferred_path) {
            Ok(_) => {
                let text =
                    crate::read_regular_utf8_capped(&deferred_path, crate::MAX_DOC_FILE_BYTES)?;
                let all = extract_deferred_table_ids(&text);
                let (rep, _issues) = crate::deferred::parse_deferred_md(&text);
                let open: HashSet<String> = rep.open_ids.into_iter().collect();
                (Some(all), Some(open))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, None),
            Err(e) => return Err(e),
        };

    for principle in &facts.principles {
        let rel = format!("principles/{}", principle.filename);
        let path = root.join(&rel);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)?;

        let mut in_fence = false;
        let mut fence_marker = String::new();
        let mut headings: HashSet<String> = HashSet::new();
        let mut current_section = "";
        let mut gate_valid_rows = 0usize;
        let mut sup_cited_rows = 0usize;
        let mut counter_cited_rows = 0usize;

        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                headings.insert(trimmed.to_owned());
                if trimmed == "## 3. Enforcement Gates" {
                    current_section = "gates";
                } else if trimmed == "### 6.1 Supporting Literature" {
                    current_section = "sup";
                } else if trimmed == "### 6.2 Counter-Evidence and Limits" {
                    current_section = "counter";
                } else if trimmed.starts_with("## ") || trimmed.starts_with("### ") {
                    current_section = "";
                }
                continue;
            }
            if !trimmed.starts_with('|') {
                continue;
            }
            match current_section {
                "gates" => {
                    let cells: Vec<&str> = trimmed
                        .trim_matches('|')
                        .split('|')
                        .map(str::trim)
                        .collect();
                    if cells.len() < 2 {
                        continue;
                    }
                    let c0 = cells[0];
                    let c1 = cells[1];
                    if c0 == "Gate" || c0.chars().all(|ch| ch == '-' || ch == ':' || ch == ' ') {
                        continue;
                    }
                    if c1.starts_with("Live")
                        || c1.starts_with("Deferred (")
                        || c1.starts_with("Planned (")
                    {
                        gate_valid_rows += 1;
                        if c1.starts_with("Deferred (")
                            && let (Some(all_ids), Some(open_ids)) = (&valid_defs, &open_defs)
                        {
                            let cited = extract_def_refs(c1);
                            if cited.is_empty() {
                                out.push(Violation::error(
                                    rel.clone(),
                                    line_no,
                                    "PRINCIPLE_DEFERRED_STALE",
                                    "Deferred gate status must cite an open DEF-xxx entry in DEFERRED.md.".to_owned(),
                                ));
                            } else {
                                for (_, def_id) in cited {
                                    if all_ids.contains(&def_id) && !open_ids.contains(&def_id) {
                                        out.push(Violation::error(
                                            rel.clone(),
                                            line_no,
                                            "PRINCIPLE_DEFERRED_STALE",
                                            format!(
                                                "Deferred entry `{def_id}` is already closed in `DEFERRED.md`; promote status to `Live`."
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        out.push(Violation::error(
                            rel.clone(),
                            line_no,
                            "PRINCIPLE_GATE",
                            format!(
                                "Enforcement gate status `{c1}` must start with `Live`, `Deferred (`, or `Planned (`."
                            ),
                        ));
                    }
                }
                "sup" if trimmed.starts_with("| [") => {
                    sup_cited_rows += 1;
                }
                "counter" if trimmed.starts_with("| [") => {
                    counter_cited_rows += 1;
                }
                _ => {}
            }
        }

        for req in REQUIRED_HEADINGS {
            if !headings.contains(*req) {
                out.push(Violation::error(
                    rel.clone(),
                    1,
                    "PRINCIPLE_SECTION",
                    format!("Missing required heading `{req}`."),
                ));
            }
        }
        if headings.contains("## 3. Enforcement Gates") && gate_valid_rows == 0 {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_GATE",
                "Section `## 3. Enforcement Gates` must contain at least one `Live`, `Deferred (`, or `Planned (` row.".to_owned(),
            ));
        }
        if headings.contains("### 6.1 Supporting Literature") && sup_cited_rows == 0 {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_EVIDENCE",
                "Section `### 6.1 Supporting Literature` must cite at least one paper row starting with `| [`.".to_owned(),
            ));
        }
        if headings.contains("### 6.2 Counter-Evidence and Limits") && counter_cited_rows == 0 {
            out.push(Violation::error(
                rel.clone(),
                1,
                "PRINCIPLE_EVIDENCE",
                "Section `### 6.2 Counter-Evidence and Limits` must cite at least one paper row starting with `| [`.".to_owned(),
            ));
        }

        if let Some(ref defs) = valid_defs {
            for (line_no, def_id) in extract_def_refs(&text) {
                if !defs.contains(&def_id) {
                    out.push(Violation::error(
                        rel.clone(),
                        line_no,
                        "PRINCIPLE_DEFERRED_REF",
                        format!(
                            "Unknown deferred entry `{def_id}` (not present in `DEFERRED.md`)."
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn extract_deferred_table_ids(text: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    let mut in_fence = false;
    let mut fence_marker = String::new();
    for line in text.lines() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let first = trimmed
            .trim_matches('|')
            .split('|')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('`')
            .trim();
        if is_def_id(first) {
            ids.insert(first.to_owned());
        }
    }
    ids
}

fn extract_def_refs(text: &str) -> Vec<(usize, String)> {
    let mut refs = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i + 7 <= bytes.len() {
            if &bytes[i..i + 4] == b"DEF-" && bytes[i + 4..i + 7].iter().all(|b| b.is_ascii_digit())
            {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + 7 == bytes.len() || !bytes[i + 7].is_ascii_alphanumeric();
                if prev_ok && next_ok {
                    refs.push((idx + 1, line[i..i + 7].to_owned()));
                    i += 7;
                    continue;
                }
            }
            i += 1;
        }
    }
    refs
}

fn is_def_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("DEF-") else {
        return false;
    };
    rest.len() == 3 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn check_version_format(version: &str, out: &mut Vec<Violation>) {
    if !is_valid_semver(version) {
        out.push(Violation::error(
            "VERSION".to_owned(),
            1,
            "VERSION_INVALID",
            format!(
                "VERSION `{version}` must match MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-(alpha|beta|rc).N (N >= 1)."
            ),
        ));
    }
}

fn is_valid_semver(version: &str) -> bool {
    let trimmed = version.trim();
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut core_parts = core.split('.');
    let (Some(maj), Some(min), Some(pat), None) = (
        core_parts.next(),
        core_parts.next(),
        core_parts.next(),
        core_parts.next(),
    ) else {
        return false;
    };
    let digits_ok = [maj, min, pat]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    // SemVer 2.0.0 forbids leading zeros, matching `cargo xtask version check`.
    let leading_zero = [maj, min, pat]
        .iter()
        .any(|p| p.len() > 1 && p.starts_with('0'));
    if !digits_ok || leading_zero {
        return false;
    }
    if let Some(p) = pre {
        let Some((kind, num)) = p.split_once('.') else {
            return false;
        };
        if !matches!(kind, "alpha" | "beta" | "rc") {
            return false;
        }
        let Ok(n) = num.parse::<u64>() else {
            return false;
        };
        if n == 0
            || num.is_empty()
            || num.starts_with('0')
            || !num.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    true
}

/// Returns the string value of a TOML `version = ...` right-hand side, ignoring a trailing
/// `# comment`, or `None` for an inline table such as `{ workspace = true }`.
fn toml_version_value(rhs: &str) -> Option<&str> {
    let rhs = rhs.trim();
    if rhs.starts_with('{') {
        return None;
    }
    if let Some(rest) = rhs.strip_prefix('"') {
        return rest.find('"').map(|end| &rest[..end]);
    }
    Some(rhs.split('#').next().unwrap_or(rhs).trim())
}

fn check_crate_versions(root: &Path, version: &str, out: &mut Vec<Violation>) -> io::Result<()> {
    let root_manifest = root.join("Cargo.toml");
    let root_manifest_present = match fs::symlink_metadata(&root_manifest) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if root_manifest_present {
        let text = crate::read_regular_utf8_capped(&root_manifest, crate::MAX_DOC_FILE_BYTES)?;
        let mut section = "";
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed;
                continue;
            }
            if section == "[workspace.package]"
                && let Some((k, rhs)) = trimmed.split_once('=')
                && k.trim() == "version"
            {
                let Some(found) = toml_version_value(rhs) else {
                    continue;
                };
                if found != version {
                    out.push(Violation::error(
                        "Cargo.toml".to_owned(),
                        idx + 1,
                        "CRATE_VERSION_DRIFT",
                        format!(
                            "Root [workspace.package] version `{found}` does not match VERSION (`{version}`)."
                        ),
                    ));
                }
                continue;
            }
            if section == "[workspace.dependencies]"
                && (trimmed.contains("path = \"crates/") || trimmed.contains("path = \"tools/"))
                && let Some(start) = trimmed.find("version = \"")
            {
                let val_start = start + "version = \"".len();
                if let Some(end_rel) = trimmed[val_start..].find('"') {
                    let found = &trimmed[val_start..val_start + end_rel];
                    if found != version {
                        out.push(Violation::error(
                            "Cargo.toml".to_owned(),
                            idx + 1,
                            "CRATE_VERSION_DRIFT",
                            format!(
                                "Local workspace dependency version `{found}` does not match VERSION (`{version}`)."
                            ),
                        ));
                    }
                }
            }
        }
    }

    let mut manifests = Vec::new();
    for root_name in ["crates", "tools"] {
        let base_dir = root.join(root_name);
        let Some(entries) = open_real_dir_entries(&base_dir)? else {
            continue;
        };
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let manifest = entry.path().join("Cargo.toml");
            match fs::symlink_metadata(&manifest) {
                Ok(_) => manifests.push(manifest),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    manifests.sort();

    for manifest in manifests {
        let rel = rel_path(root, &manifest);
        let text = crate::read_regular_utf8_capped(&manifest, crate::MAX_DOC_FILE_BYTES)?;
        let mut in_package = false;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_package = trimmed == "[package]";
                continue;
            }
            if !in_package {
                continue;
            }
            if trimmed.starts_with("version.workspace") {
                break;
            }
            if let Some((_, rhs)) = trimmed.split_once('=')
                && trimmed.split('=').next().map(str::trim) == Some("version")
            {
                // `version = { workspace = true }` inherits like `version.workspace = true`.
                let Some(found) = toml_version_value(rhs) else {
                    break;
                };
                if found != version {
                    out.push(Violation::error(
                        rel.clone(),
                        idx + 1,
                        "CRATE_VERSION_DRIFT",
                        format!("Crate version `{found}` does not match VERSION (`{version}`)."),
                    ));
                }
                break;
            }
        }
    }
    Ok(())
}

pub fn collect_markdown_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut visited_entries = 0usize;
    walk_dir(root, root, 0, &mut visited_entries, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited_entries: &mut usize,
    out: &mut Vec<PathBuf>,
) -> io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "directory recursion depth exceeded {MAX_WALK_DEPTH} at '{}'",
                dir.display()
            ),
        ));
    }
    for entry in fs::read_dir(dir)? {
        if *visited_entries >= MAX_WALK_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "directory entry traversal exceeded {MAX_WALK_ENTRIES} at '{}'",
                    dir.display()
                ),
            ));
        }
        *visited_entries = visited_entries.saturating_add(1);
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            walk_dir(root, &path, depth + 1, visited_entries, out)?;
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
            let _ = root;
            out.push(path);
        }
    }
    Ok(())
}

pub fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn is_header_required(rel: &str) -> bool {
    if rel == "scripts/README.md" || rel == "DEFERRED.md" {
        return true;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() == 3 && parts[0] == "brand" && parts[2] == "README.md" {
        return true;
    }
    parts.len() == 2 && HEADER_DIRS.contains(&parts[0]) && parts[1].ends_with(".md")
}

fn is_core_doc(rel: &str) -> bool {
    if !rel.contains('/') {
        return true;
    }
    is_header_required(rel)
}

fn is_partition_checked_doc(rel: &str) -> bool {
    matches!(rel, "README.md" | "SUPPORT.md")
        || rel.starts_with("design/")
        || rel.starts_with("adr/")
        || rel.starts_with("specs/")
        || rel.starts_with("features/")
        || rel.starts_with("principles/")
}

fn parse_leading_ascii_usize(s: &str) -> Option<(usize, &str)> {
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if end == 0 {
        return None;
    }
    let val = s[..end].parse::<usize>().ok()?;
    Some((val, &s[end..]))
}

fn check_roadmap_partition_drift(
    rel: &str,
    text: &str,
    facts: &RepoFacts,
    out: &mut Vec<Violation>,
) {
    let total = facts.roadmap.total;
    if total == 0 {
        return;
    }
    let expected = facts.roadmap.partition_label();
    let graduated = facts.roadmap.graduated_partition(&facts.graduated_crates);
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    for (idx, line) in body_text.split('\n').enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let line_no = skipped + idx + 1;
        let bytes = line.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            if !bytes[pos].is_ascii_digit() || (pos > 0 && bytes[pos - 1].is_ascii_digit()) {
                pos += 1;
                continue;
            }
            let Some((n1, rest1)) = parse_leading_ascii_usize(&line[pos..]) else {
                pos += 1;
                continue;
            };
            let matched = (|| -> Option<(usize, usize, usize, usize, usize, usize)> {
                let r1 = rest1.strip_prefix(" + ")?;
                let (n2, rest2) = parse_leading_ascii_usize(r1)?;
                let r2 = rest2.strip_prefix(" + ")?;
                let (n3, rest3) = parse_leading_ascii_usize(r2)?;
                let r3 = rest3.strip_prefix(" + ")?;
                let (n4, rest4) = parse_leading_ascii_usize(r3)?;
                let r4 = rest4.strip_prefix(" = ")?;
                let (rhs, tail) = parse_leading_ascii_usize(r4)?;
                if tail.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                    return None;
                }
                let consumed = line[pos..].len() - tail.len();
                Some((n1, n2, n3, n4, rhs, consumed))
            })();
            if let Some((a, b, c, d, rhs, consumed)) = matched {
                if a + b + c + d == rhs {
                    let found = &line[pos..pos + consumed];
                    if rhs == total && found != expected {
                        out.push(Violation::error(
                            rel.to_owned(),
                            line_no,
                            "ROADMAP_PARTITION_DRIFT",
                            format!(
                                "Stale crate partition '{found}' does not match canonical roadmap partition '{expected}' (design/roadmap.md)."
                            ),
                        ));
                    } else if let Some((grad_total, ref grad_expected)) = graduated
                        && rhs == grad_total
                        && found != grad_expected.as_str()
                    {
                        out.push(Violation::error(
                            rel.to_owned(),
                            line_no,
                            "ROADMAP_PARTITION_DRIFT",
                            format!(
                                "Stale post-graduation crate partition '{found}' does not match expected '{grad_expected}' (.srx/graduated.toml)."
                            ),
                        ));
                    }
                }
                pos += consumed;
            } else {
                pos += 1;
            }
        }
    }
}

fn check_sync_blocks(rel: &str, text: &str, facts: &RepoFacts, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let lines: Vec<&str> = body_text.split('\n').collect();
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let mut i = 0;
    while i < lines.len() {
        if update_fence(lines[i], &mut in_fence, &mut fence_marker) || in_fence {
            i += 1;
            continue;
        }
        let trimmed = lines[i].trim();
        if let Some(id) = parse_marker_id(trimmed, SYNC_START_PREFIX) {
            let Some(expected) = render_block(&id, facts) else {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + i + 1,
                    "SYNC_UNKNOWN_ID",
                    format!("Unknown sync block id: {id}"),
                ));
                i += 1;
                continue;
            };
            let end_marker = format!("{SYNC_END_PREFIX}{id} -->");
            let mut j = i + 1;
            let mut body = Vec::new();
            let mut found = false;
            while j < lines.len() {
                if lines[j].trim() == end_marker {
                    found = true;
                    break;
                }
                body.push(lines[j]);
                j += 1;
            }
            if !found {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + i + 1,
                    "SYNC_UNCLOSED",
                    format!("Unclosed sync block: {id}"),
                ));
                break;
            }
            if body.join("\n") != expected {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + i + 1,
                    "SYNC_DRIFT",
                    format!("Sync block `{id}` is stale. Run `cargo xtask docs sync`."),
                ));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
}

fn check_header(rel: &str, text: &str, version: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let mut head: Vec<(usize, &str)> = Vec::new();
    for (idx, line) in body_text.lines().take(20).enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        head.push((skipped + idx + 1, line));
    }
    let has_h1 = head.iter().any(|(_, l)| l.starts_with("# "));
    if !has_h1 {
        out.push(Violation::error(
            rel.to_owned(),
            skipped + 1,
            "HEADER_MISSING",
            "Missing `# Title` heading in top 20 lines.".to_owned(),
        ));
    }

    for (key, label) in [
        ("* **Author:**", "Author"),
        ("* **Version:**", "Version"),
        ("* **Status:**", "Status"),
        ("* **Standard:**", "Standard"),
    ] {
        if !head.iter().any(|(_, l)| l.starts_with(key)) {
            out.push(Violation::error(
                rel.to_owned(),
                skipped + 1,
                "HEADER_MISSING",
                format!("Missing canonical `{label}` header field."),
            ));
        }
    }

    let expected_ver = format!("* **Version:** `{version}`");
    for (line_no, line) in head {
        if line.starts_with("* **Version:**") && !line.starts_with(&expected_ver) {
            out.push(Violation::error(
                rel.to_owned(),
                line_no,
                "HEADER_STALE",
                format!("Header Version does not match VERSION (`{version}`)."),
            ));
        }
        if line.contains("Full Vision Induction (release slicing deferred)") {
            out.push(Violation::error(
                rel.to_owned(),
                line_no,
                "HEADER_STALE",
                "Remove stale `Full Vision Induction (release slicing deferred)` phase.".to_owned(),
            ));
        }
        if line.contains("MIT OR Apache-2.0") && line.contains("core") {
            out.push(Violation::error(
                rel.to_owned(),
                line_no,
                "HEADER_STALE",
                "Core Sharbh license is `Apache-2.0`, not `MIT OR Apache-2.0`.".to_owned(),
            ));
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

pub(crate) fn is_within_root(root: &Path, candidate: &Path) -> bool {
    let norm_root = lexical_normalize(root);
    let norm_candidate = lexical_normalize(candidate);
    if !norm_candidate.starts_with(&norm_root) {
        return false;
    }
    if fs::symlink_metadata(candidate).is_ok()
        && let (Ok(canon_root), Ok(canon_dest)) =
            (fs::canonicalize(root), fs::canonicalize(candidate))
        && !canon_dest.starts_with(&canon_root)
    {
        return false;
    }
    true
}

fn check_links_and_anchors(
    root: &Path,
    file: &Path,
    rel: &str,
    text: &str,
    heading_cache: &mut HashMap<PathBuf, HashSet<String>>,
    out: &mut Vec<Violation>,
) {
    let (skipped, body_text) = strip_frontmatter(text);
    let parent = file.parent().unwrap_or(root);
    let mut in_fence = false;
    let mut fence_marker = String::new();

    for (idx, line) in body_text.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let cleaned = strip_inline_code(line);
        let mut targets = Vec::new();
        collect_markdown_links(&cleaned, &mut targets);
        collect_html_links(&cleaned, &mut targets);

        for target in targets {
            let t = target.trim();
            if t.is_empty()
                || t.starts_with("http://")
                || t.starts_with("https://")
                || t.starts_with("mailto:")
                || t.starts_with("file://")
                || t.starts_with("data:")
            {
                continue;
            }
            let (path_part, anchor_part) = match t.split_once('#') {
                Some((p, a)) => (p, Some(a)),
                None => (t, None),
            };
            let dest = if path_part.is_empty() {
                file.to_path_buf()
            } else {
                parent.join(path_part)
            };
            if !path_part.is_empty() && !is_within_root(root, &dest) {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "BROKEN_LINK",
                    format!("Relative link escapes repository root: `{t}`"),
                ));
                continue;
            }
            if !path_part.is_empty() && !dest.exists() {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "BROKEN_LINK",
                    format!("Broken relative link: `{t}`"),
                ));
                continue;
            }
            if let Some(anchor) = anchor_part
                && !anchor.is_empty()
                && fs::symlink_metadata(&dest)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                && dest.extension().and_then(|e| e.to_str()) == Some("md")
            {
                let slugs = get_or_load_headings(&dest, heading_cache);
                if !slugs.contains(anchor) {
                    out.push(Violation::error(
                        rel.to_owned(),
                        skipped + idx + 1,
                        "BROKEN_ANCHOR",
                        format!("Anchor `#{anchor}` not found in `{t}`"),
                    ));
                }
            }
        }
    }
}

fn get_or_load_headings<'a>(
    path: &Path,
    cache: &'a mut HashMap<PathBuf, HashSet<String>>,
) -> &'a HashSet<String> {
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    cache.entry(key).or_insert_with(|| {
        let mut slugs = HashSet::new();
        let Ok(text) = crate::read_regular_utf8_capped(path, crate::MAX_DOC_FILE_BYTES) else {
            return slugs;
        };
        let mut seen = HashMap::new();
        let mut in_fence = false;
        let mut fence_marker = String::new();
        for line in text.lines() {
            if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                let heading = trimmed.trim_start_matches('#').trim();
                insert_heading_slug(slugify(heading), &mut seen, &mut slugs);
            }
            for tag in ["<h1", "<h2", "<h3", "<h4"] {
                if let Some(pos) = trimmed.find(tag)
                    && let Some(gt) = trimmed[pos..].find('>')
                {
                    let inner_start = pos + gt + 1;
                    let close = format!("</{}", &tag[1..]);
                    if let Some(end) = trimmed[inner_start..].find(&close) {
                        let s = slugify(&trimmed[inner_start..inner_start + end]);
                        insert_heading_slug(s, &mut seen, &mut slugs);
                    }
                }
            }
        }
        slugs
    })
}

/// Records `slug`, adding GitHub's `-1`, `-2`, ... suffix when a heading slug repeats.
fn insert_heading_slug(
    slug: String,
    seen: &mut HashMap<String, usize>,
    slugs: &mut HashSet<String>,
) {
    if slug.is_empty() {
        return;
    }
    let count = seen.entry(slug.clone()).or_insert(0);
    if *count == 0 {
        slugs.insert(slug);
    } else {
        slugs.insert(format!("{slug}-{count}"));
    }
    *count += 1;
}

pub fn slugify(heading: &str) -> String {
    let mut no_tags = String::with_capacity(heading.len());
    let mut in_tag = false;
    for ch in heading.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => no_tags.push(ch),
            _ => {}
        }
    }
    let mut out = String::new();
    for ch in no_tags.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

fn check_mermaid(rel: &str, text: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let lines: Vec<&str> = body_text.lines().collect();
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let mut i = 0;
    while i < lines.len() {
        let was_in_fence = in_fence;
        let toggled = update_fence(lines[i], &mut in_fence, &mut fence_marker);
        if !was_in_fence && toggled {
            let trimmed = lines[i].trim_start();
            let info = trimmed[fence_marker.len()..].trim();
            if info == "mermaid" {
                let start = skipped + i + 1;
                let mut j = i + 1;
                let mut first_non_empty: Option<(usize, &str)> = None;
                while j < lines.len() {
                    if update_fence(lines[j], &mut in_fence, &mut fence_marker) && !in_fence {
                        break;
                    }
                    let l = lines[j].trim();
                    if first_non_empty.is_none() && !l.is_empty() {
                        first_non_empty = Some((skipped + j + 1, l));
                    }
                    check_mermaid_label_chars(rel, skipped + j + 1, lines[j], out);
                    j += 1;
                }
                match first_non_empty {
                    Some((_, decl))
                        if decl.starts_with("flowchart TD") || decl.starts_with("flowchart LR") => {
                    }
                    Some((ln, decl)) => out.push(Violation::error(
                        rel.to_owned(),
                        ln,
                        "MERMAID_INVALID",
                        format!(
                            "Mermaid must start with `flowchart TD` or `flowchart LR`: `{decl}`"
                        ),
                    )),
                    None => out.push(Violation::error(
                        rel.to_owned(),
                        start,
                        "MERMAID_INVALID",
                        "Empty Mermaid diagram block.".to_owned(),
                    )),
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn check_mermaid_label_chars(rel: &str, line_no: usize, line: &str, out: &mut Vec<Violation>) {
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        let label = &after[..end];
        if label.contains('<') || label.contains('>') {
            out.push(Violation::error(
                rel.to_owned(),
                line_no,
                "MERMAID_INVALID",
                format!("Mermaid label contains `<` or `>`: `{label}`"),
            ));
        }
        rest = &after[end + 1..];
    }
}

fn check_bare_arxiv(rel: &str, text: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    for (idx, line) in body_text.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        if contains_bare_arxiv_id(line) {
            out.push(Violation::error(
                rel.to_owned(),
                skipped + idx + 1,
                "BARE_ARXIV_ID",
                "Write arXiv IDs as clickable links to `https://arxiv.org/abs/<id>`.".to_owned(),
            ));
        }
    }
}

fn contains_bare_arxiv_id(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 9 < bytes.len() {
        let is_pattern = bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4] == b'.'
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit();
        if is_pattern {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let prefix = &line[..i];
            let linked_url = prefix.ends_with("arxiv.org/abs/")
                || prefix.ends_with("arxiv.org/pdf/")
                || is_inside_doi_prefix(prefix);
            let in_md_link_text = prefix.ends_with('[') || prefix.ends_with("[`");
            let mut end = i + 10;
            if end + 1 < bytes.len() && bytes[end] == b'v' && bytes[end + 1].is_ascii_digit() {
                end += 2;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if before_ok && after_ok && !linked_url {
                let after = &line[end..];
                let closes_to_arxiv = (in_md_link_text
                    && (after.starts_with("](https://arxiv.org/abs/")
                        || after.starts_with("`](https://arxiv.org/abs/")))
                    || (prefix.contains('[') && after.contains("](https://arxiv.org/abs/"));
                if !closes_to_arxiv {
                    return true;
                }
            }
            i += 10;
            continue;
        }
        i += 1;
    }
    false
}

fn is_inside_doi_prefix(prefix: &str) -> bool {
    let token = prefix
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '[' | '(' | '`' | '"' | '\''))
        .next()
        .unwrap_or("");
    token.starts_with("10.") || token.starts_with("https://doi.org/10.")
}

pub fn check_public_jargon_text(rel: &str, text: &str) -> Vec<Violation> {
    let mut out = Vec::new();
    check_public_jargon(rel, text, &mut out);
    out
}

fn is_investor_surface(rel: &str) -> bool {
    rel.starts_with("pitch/")
        || rel.starts_with("investors/")
        || rel == "design/venture.md"
        || rel == "design/investors.md"
        || rel == "brand/VOICE.md"
        || rel == "design/linkedin.md"
}

fn check_pitch_solicitation(rel: &str, text: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let lower_phrases = [
        "valuation cap",
        "pre-money",
        "post-money",
        "convertible note",
        "equity round",
        "seed round",
        "pre-seed",
        "raising",
        "discount rate",
        "pro rata",
        "lead check",
        "term sheet",
        "506(b)",
        "506(c)",
        "reg d",
        "invest now",
        "accredited only",
        "wire instructions",
        "back us",
        "fundraise",
        "fundraising",
        "series seed",
        "series a",
        "bridge round",
        "priced round",
        "soft-circle",
        "liquidation preference",
        "accredited investor",
        "private placement",
        "general solicitation",
        "saft",
        "rule 502(c)",
    ];
    for (idx, line) in body_text.lines().enumerate() {
        if contains_word_strict_hyphen(line, "SAFE") {
            out.push(Violation::error(
                rel.to_owned(),
                skipped + idx + 1,
                "PITCH_SOLICITATION_TERM",
                "Remove securities-offering term `SAFE` from public investor surface.".to_owned(),
            ));
        }
        let lower = line.to_lowercase();
        for phrase in lower_phrases {
            if contains_phrase_strict(&lower, phrase) {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "PITCH_SOLICITATION_TERM",
                    format!(
                        "Remove securities-offering phrase `{phrase}` from public investor surface."
                    ),
                ));
            }
        }
    }
}

fn contains_word_strict_hyphen(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let prev_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let next_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn contains_phrase_strict(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let prev_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn strip_inline_code_spans(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
            out.push(' ');
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

fn check_public_ascii_author(rel: &str, text: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    for (idx, line) in body_text.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let prose = strip_inline_code_spans(line);
        if prose.contains("Sarvex ☠") {
            out.push(Violation::error(
                rel.to_owned(),
                skipped + idx + 1,
                "PUBLIC_ASCII_AUTHOR",
                "Use plain ASCII 'Sarvex Jatasra' in public, brand, and trademark docs.".to_owned(),
            ));
        }
    }
}

fn check_public_jargon(rel: &str, text: &str, out: &mut Vec<Violation>) {
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let banned = [
        "egm",
        "goldfish",
        "egm-draft",
        "egm-review",
        "egm-brainstorm",
        "full vision induction",
    ];
    for (idx, line) in body_text.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        let lower = line.to_lowercase();
        for term in banned {
            if contains_word(&lower, term) {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "PUBLIC_JARGON",
                    format!("Remove internal workflow term `{term}` from public doc."),
                ));
            }
        }
    }
    if is_investor_surface(rel) {
        check_pitch_solicitation(rel, text, out);
    }
}

fn check_forbidden_style(
    rel: &str,
    text: &str,
    glossary: &crate::glossary::SteGlossary,
    out: &mut Vec<Violation>,
) {
    let (skipped, body_text) = strip_frontmatter(text);
    let mut in_fence = false;
    let mut fence_marker = String::new();
    let mut in_paper_catalog = false;
    let mut in_evidence_section = false;
    let is_principle_doc = rel.starts_with("principles/") || rel == "design/principles.md";
    let contractions = ["don't", "won't", "can't", "it's", "isn't", "aren't"];
    for (idx, line) in body_text.lines().enumerate() {
        if update_fence(line, &mut in_fence, &mut fence_marker) || in_fence {
            continue;
        }
        if rel == "research/README.md" {
            let trimmed = line.trim();
            if trimmed.starts_with("## Master Paper Catalog") {
                in_paper_catalog = true;
                continue;
            } else if trimmed.starts_with("## ") {
                in_paper_catalog = false;
            }
            if in_paper_catalog && trimmed.starts_with("| [`") {
                continue;
            }
        } else if is_principle_doc {
            let trimmed = line.trim();
            if trimmed.starts_with("## 6. Evidence Base")
                || trimmed.starts_with("### 6.1")
                || trimmed.starts_with("### 6.2")
            {
                in_evidence_section = true;
                continue;
            } else if trimmed.starts_with("## ") {
                in_evidence_section = false;
            }
            if in_evidence_section && trimmed.starts_with("| [`") {
                continue;
            }
        }
        let cleaned = strip_inline_code(line).to_lowercase();
        for term in contractions {
            if contains_word(&cleaned, term) {
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "FORBIDDEN_STYLE",
                    format!("Forbidden ASD-STE100 term `{term}`."),
                ));
            }
        }
        for term in &glossary.banned_terms {
            if contains_word(&cleaned, term) {
                let message = if let Some(repl) = glossary.replacements.get(term) {
                    format!("Forbidden ASD-STE100 term `{term}` (use `{repl}` instead).")
                } else {
                    format!("Forbidden ASD-STE100 term `{term}`.")
                };
                out.push(Violation::error(
                    rel.to_owned(),
                    skipped + idx + 1,
                    "FORBIDDEN_STYLE",
                    message,
                ));
            }
        }
    }
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let prev_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

fn collect_markdown_links(line: &str, out: &mut Vec<String>) {
    let mut rest = line;
    while let Some(pos) = rest.find("](") {
        let after = &rest[pos + 2..];
        let mut depth = 0usize;
        let mut end = None;
        for (i, ch) in after.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    end = Some(i);
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        if let Some(end_idx) = end {
            let raw = after[..end_idx].trim();
            let target = raw.split_whitespace().next().unwrap_or("");
            if !target.is_empty() {
                out.push(target.to_owned());
            }
            rest = &after[end_idx + 1..];
        } else {
            break;
        }
    }
}

fn collect_html_links(line: &str, out: &mut Vec<String>) {
    for attr in ["href=\"", "src=\""] {
        let mut rest = line;
        while let Some(pos) = rest.find(attr) {
            let after = &rest[pos + attr.len()..];
            if let Some(end) = after.find('"') {
                out.push(after[..end].to_owned());
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
}

const WORKBENCH_NORMATIVE_DOCS: &[&str] = &[
    "specs/surfaces.md",
    "specs/proto.md",
    "design/opencode.md",
    "design/t3code.md",
    "design/zed.md",
    "design/shell.md",
    "design/antigravity.md",
];

const WORKBENCH_RETIRED_TOKENS: &[&str] = &[
    "workbench-layout.v3.json",
    "shell-layout.v2.json",
    "quota-panel.v1.json",
];

fn check_workbench_retired_tokens(rel: &str, text: &str, out: &mut Vec<Violation>) {
    if !WORKBENCH_NORMATIVE_DOCS.contains(&rel) {
        return;
    }
    for (idx, line) in text.lines().enumerate() {
        for tok in WORKBENCH_RETIRED_TOKENS {
            if line.contains(tok) {
                out.push(Violation::error(
                    rel.to_owned(),
                    idx + 1,
                    "WORKBENCH_RETIRED_TOKEN",
                    format!(
                        "Retired workbench token '{tok}' is forbidden in normative surface docs."
                    ),
                ));
            }
        }
        let stale_00d9 =
            line.contains("0x00D9") && (rel != "specs/proto.md" || line.contains("CHAT_BACKEND"));
        if stale_00d9 {
            out.push(Violation::error(
                rel.to_owned(),
                idx + 1,
                "WORKBENCH_RETIRED_TOKEN",
                "Retired workbench token '0x00D9' is forbidden in normative surface docs."
                    .to_owned(),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ascii_author_ignores_fences_and_backticks() {
        let mut ok = Vec::new();
        let sample_ok = "Use plain ASCII `Sarvex Jatasra`. Keep `Sarvex ☠ Jatasra` for Git.\n```toml\nname = \"Sarvex ☠ Jatasra\"\n```\n";
        check_public_ascii_author("brand/VOICE.md", sample_ok, &mut ok);
        assert!(ok.is_empty(), "unexpected violations: {ok:?}");

        let mut bad = Vec::new();
        check_public_ascii_author("README.md", "Copyright 2026 Sarvex ☠ Jatasra", &mut bad);
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].code, "PUBLIC_ASCII_AUTHOR");
    }

    #[test]
    fn semver_rejects_leading_zeros_like_xtask() {
        assert!(is_valid_semver("0.0.1"));
        assert!(is_valid_semver("0.10.0"));
        assert!(is_valid_semver("0.1.0-rc.10"));
        assert!(!is_valid_semver("01.0.0"));
        assert!(!is_valid_semver("0.01.0"));
        assert!(!is_valid_semver("0.0.01"));
        assert!(!is_valid_semver("0.1.0-alpha.01"));
    }

    #[test]
    fn linkedin_and_voice_enforce_strict_style_and_non_solicitation() {
        assert!(STYLE_STRICT_DOCS.contains(&"brand/VOICE.md"));
        assert!(STYLE_STRICT_DOCS.contains(&"design/linkedin.md"));
        assert!(is_investor_surface("brand/VOICE.md"));
        assert!(is_investor_surface("design/linkedin.md"));

        let clean = "Local-first Rust runtime that isolates code agents. Apache-2.0. v0.0.1.";
        for path in ["brand/VOICE.md", "design/linkedin.md"] {
            let mut ok = Vec::new();
            check_pitch_solicitation(path, clean, &mut ok);
            assert!(ok.is_empty(), "unexpected violations for {path}: {ok:?}");
        }

        let mut bad_voice = Vec::new();
        check_pitch_solicitation(
            "brand/VOICE.md",
            "Join our seed round via SAFE.",
            &mut bad_voice,
        );
        assert_eq!(bad_voice.len(), 2, "expected 2 violations: {bad_voice:?}");
        assert!(
            bad_voice
                .iter()
                .all(|v| v.code == "PITCH_SOLICITATION_TERM")
        );

        let mut bad_linkedin = Vec::new();
        check_pitch_solicitation(
            "design/linkedin.md",
            "Avoid general solicitation under rule 502(c).",
            &mut bad_linkedin,
        );
        assert_eq!(
            bad_linkedin.len(),
            2,
            "expected 2 violations: {bad_linkedin:?}"
        );
        assert!(
            bad_linkedin
                .iter()
                .all(|v| v.code == "PITCH_SOLICITATION_TERM")
        );
    }

    #[test]
    fn crate_version_check_accepts_inherited_table_and_trailing_comment() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-docgen-ver-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let manifests = [
            ("inherit", "version = { workspace = true }"),
            ("comment", "version = \"0.0.1\" # keep in sync"),
            ("dotted", "version.workspace = true"),
            ("drift", "version = \"0.0.2\""),
        ];
        for (name, version_line) in manifests {
            let body = format!("[package]\nname = \"{name}\"\n{version_line}\n");
            let crate_dir = dir.join("crates").join(name);
            if let Err(e) = fs::create_dir_all(&crate_dir) {
                panic!("mkdir failed: {e}");
            }
            if let Err(e) = fs::write(crate_dir.join("Cargo.toml"), body) {
                panic!("write failed: {e}");
            }
        }

        let mut out = Vec::new();
        if let Err(e) = check_crate_versions(&dir, "0.0.1", &mut out) {
            panic!("check failed: {e}");
        }
        let drift: Vec<&str> = out
            .iter()
            .filter(|v| v.code == "CRATE_VERSION_DRIFT")
            .map(|v| v.file.as_str())
            .collect();
        assert_eq!(drift, ["crates/drift/Cargo.toml"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_dir_enforces_entry_cap_and_rejects_symlink_dir() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-docgen-check-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(dir.join("empty-subdir")) {
            panic!("mkdir failed: {e}");
        }

        let mut capped = MAX_WALK_ENTRIES;
        let mut out = Vec::new();
        assert!(walk_dir(&dir, &dir, 0, &mut capped, &mut out).is_err());

        let missing = dir.join("missing");
        assert!(matches!(open_real_dir_entries(&missing), Ok(None)));

        #[cfg(unix)]
        {
            let link = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(open_real_dir_entries(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workbench_retired_token_lint_flags_normative_docs_and_allows_roam() {
        let mut out = Vec::new();
        check_workbench_retired_tokens(
            "specs/surfaces.md",
            "ok\nPersist in quota-panel.v1.json\n",
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code, "WORKBENCH_RETIRED_TOKEN");
        assert_eq!(out[0].line, 2);

        out.clear();
        check_workbench_retired_tokens(
            "design/opencode.md",
            "Use shell-layout.v2.json and workbench-layout.v3.json\n",
            &mut out,
        );
        assert_eq!(out.len(), 2);

        out.clear();
        check_workbench_retired_tokens(
            "design/shell.md",
            "Old opcode 0x00D9 for backend list\n",
            &mut out,
        );
        assert_eq!(out.len(), 1);

        // Roam legitimately owns 0x00D9 (CMD_ROAM_PLACE_LIST); proto.md allows 0x00D9 without CHAT_BACKEND.
        out.clear();
        check_workbench_retired_tokens("design/roam.md", "CMD_ROAM_PLACE_LIST 0x00D9\n", &mut out);
        check_workbench_retired_tokens("specs/proto.md", "CMD_ROAM_PLACE_LIST 0x00D9\n", &mut out);
        assert!(out.is_empty());

        check_workbench_retired_tokens(
            "specs/proto.md",
            "CMD_CHAT_BACKEND_LIST 0x00D9\n",
            &mut out,
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn repeated_headings_get_github_numeric_suffixes() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-docgen-dup-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let doc = dir.join("doc.md");
        if let Err(e) = fs::write(&doc, "## Overview\n## Overview\n## Overview\n") {
            panic!("write failed: {e}");
        }

        let mut cache = HashMap::new();
        let slugs = get_or_load_headings(&doc, &mut cache);
        assert!(slugs.contains("overview"));
        assert!(slugs.contains("overview-1"));
        assert!(slugs.contains("overview-2"));
        assert!(!slugs.contains("overview-3"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roadmap_partition_drift_supports_post_m3_graduated_crates() {
        let mut facts = RepoFacts {
            version: "0.1.0".to_owned(),
            workspace_members: Vec::new(),
            dossiers: crate::scan::DossierStats {
                total: 0,
                supersede: 0,
                foundation: 0,
                interop: 0,
                disqualified: 0,
                missing_verdict_paths: Vec::new(),
            },
            roadmap: crate::scan::RoadmapStats {
                v010: 21,
                v020: 8,
                v030: 5,
                v040: 10,
                total: 44,
                self_host_checkpoint: 21,
            },
            spec_count: 0,
            adrs: Vec::new(),
            principles: Vec::new(),
            doors: Vec::new(),
            feature_doc_count: 0,
            subsystem_spec_count: 0,
            paper_count: 0,
            topic_brief_count: 0,
            scripts: Vec::new(),
            tokens: None,
            narrative: None,
            features_catalog: None,
            pitch_release: None,
            graduated_crates: Vec::new(),
        };

        let mut out = Vec::new();
        check_roadmap_partition_drift("design/apps.md", "21 + 8 + 5 + 10 = 44\n", &facts, &mut out);
        assert!(out.is_empty());
        check_roadmap_partition_drift("design/apps.md", "20 + 9 + 5 + 10 = 44\n", &facts, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code, "ROADMAP_PARTITION_DRIFT");

        facts.graduated_crates.push(crate::scan::GraduatedCrate {
            crate_name: "srx-editor".to_owned(),
            ring: Some("L0".to_owned()),
        });
        let mut grad_out = Vec::new();
        check_roadmap_partition_drift(
            "design/apps.md",
            "20 + 8 + 5 + 10 = 43\n",
            &facts,
            &mut grad_out,
        );
        assert!(grad_out.is_empty());
        check_roadmap_partition_drift(
            "design/apps.md",
            "19 + 9 + 5 + 10 = 43\n",
            &facts,
            &mut grad_out,
        );
        assert_eq!(grad_out.len(), 1);
        assert_eq!(grad_out[0].code, "ROADMAP_PARTITION_DRIFT");
    }
}
