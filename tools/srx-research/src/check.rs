//! Fail-closed validator for `research/catalog.yaml`, receipts, prose, artifacts, and views.

use crate::json::read_jsonl;
use crate::model::{
    CATALOG_REL_PATH, CATALOG_SCHEMA, Catalog, PROTOCOL_REL_PATH, RECEIPT_SCHEMA,
    RECEIPTS_REL_PATH, SharbhRelation, TrustTier, normalize_title_key,
};
use crate::policy::{find_shallow_prose_issue, find_ste_violation, validate_grade};
use crate::query::strip_arxiv_version;
use crate::render::render_all;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub file: String,
    pub message: String,
}

const REQUIRED_RECEIPT_FIELDS: &[&str] = &[
    "schema",
    "receipt_id",
    "instant_utc",
    "domain",
    "substrate",
    "substrate_kind",
    "substrate_tier",
    "canonical_identity_resolved",
    "transport",
    "endpoint",
    "query_verbatim",
    "date_bounds",
    "http_status",
    "records_returned",
    "records_admitted",
    "records_rejected",
    "dedup_dropped",
    "result_set_digest",
    "update_method",
    "exhaustion",
];

pub const RECENT_CUTOFF_YEAR: u16 = 2025;
const MAX_WALK_DEPTH: usize = 64;
const MAX_WALK_ENTRIES: usize = 16_384;

fn open_real_dir_entries(dir: &Path) -> Result<Option<fs::ReadDir>, String> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to stat {}: {e}", dir.display())),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing symlinked research directory: {}",
            dir.display()
        )),
        Ok(meta) if !meta.file_type().is_dir() => Ok(None),
        Ok(_) => fs::read_dir(dir)
            .map(Some)
            .map_err(|e| format!("failed to read {}: {e}", dir.display())),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResearchCheckOptions {
    pub min_domain_papers: Option<usize>,
    pub min_peer_reviewed_per_domain: Option<usize>,
    pub min_recent_per_domain: Option<usize>,
    pub min_adopt_per_domain: Option<usize>,
    pub min_validate_per_domain: Option<usize>,
    pub min_baseline_per_domain: Option<usize>,
    pub min_multi_claim_per_domain: Option<usize>,
    pub min_cached_pdf_per_domain: Option<usize>,
    pub min_threat_per_domain: Option<usize>,
    pub min_counterpoint_per_domain: Option<usize>,
    pub require_threat_per_domain: bool,
    pub require_counterpoint_per_domain: bool,
}

impl ResearchCheckOptions {
    pub fn strict() -> Self {
        Self {
            min_domain_papers: Some(53),
            min_peer_reviewed_per_domain: Some(38),
            min_recent_per_domain: Some(39),
            min_adopt_per_domain: Some(13),
            min_validate_per_domain: Some(10),
            min_baseline_per_domain: Some(10),
            min_multi_claim_per_domain: Some(10),
            min_cached_pdf_per_domain: Some(10),
            min_threat_per_domain: Some(10),
            min_counterpoint_per_domain: Some(10),
            require_threat_per_domain: true,
            require_counterpoint_per_domain: true,
        }
    }
}

pub fn published_year(published: &str) -> Option<u16> {
    let prefix = published.get(..4)?;
    if prefix.bytes().all(|b| b.is_ascii_digit()) {
        prefix.parse::<u16>().ok()
    } else {
        None
    }
}

pub fn check_repo(
    root: &Path,
    check_render_drift: bool,
) -> Result<(Catalog, Vec<Violation>), String> {
    check_repo_with_options(root, check_render_drift, ResearchCheckOptions::default())
}

pub fn check_repo_with_options(
    root: &Path,
    check_render_drift: bool,
    opts: ResearchCheckOptions,
) -> Result<(Catalog, Vec<Violation>), String> {
    let version = read_version(root)?;
    let catalog = Catalog::load(&root.join(CATALOG_REL_PATH))?;
    let mut violations = Vec::new();

    if catalog.schema != CATALOG_SCHEMA {
        violations.push(Violation {
            code: "CATALOG_SCHEMA",
            file: CATALOG_REL_PATH.to_owned(),
            message: format!(
                "Expected schema `{CATALOG_SCHEMA}`, found `{}`.",
                catalog.schema
            ),
        });
    }

    let mut domain_slugs = HashSet::new();
    for d in &catalog.domains {
        if !domain_slugs.insert(d.slug.clone()) {
            violations.push(Violation {
                code: "DUPLICATE_DOMAIN",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Duplicate domain slug `{}`.", d.slug),
            });
        }
        for artifact in d.specs.iter().chain(d.adrs.iter()) {
            if !root.join(artifact).exists() {
                violations.push(Violation {
                    code: "BROKEN_TARGET_ARTIFACT",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Domain `{}` references missing artifact `{artifact}`.",
                        d.slug
                    ),
                });
            }
        }
    }

    // Check admitted papers.
    let mut admitted_ids = HashSet::new();
    let mut seen_titles: HashMap<String, String> = HashMap::new();
    for p in &catalog.papers {
        if !admitted_ids.insert(p.canonical_id.clone()) {
            violations.push(Violation {
                code: "DUPLICATE_ID",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Duplicate admitted canonical_id `{}`.", p.canonical_id),
            });
        }
        let norm_title = normalize_title_key(&p.title);
        if !norm_title.is_empty() {
            if let Some(existing_id) = seen_titles.get(&norm_title) {
                violations.push(Violation {
                    code: "DUPLICATE_TITLE",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Paper `{}` duplicates normalized title of `{existing_id}`.",
                        p.canonical_id
                    ),
                });
            } else {
                seen_titles.insert(norm_title, p.canonical_id.clone());
            }
        }
        if !domain_slugs.contains(&p.domain) {
            violations.push(Violation {
                code: "UNKNOWN_DOMAIN",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!(
                    "Paper `{}` uses unregistered domain `{}`.",
                    p.canonical_id, p.domain
                ),
            });
        }
        if matches!(p.trust_tier, TrustTier::T0 | TrustTier::T7 | TrustTier::T6) {
            violations.push(Violation {
                code: "FORBIDDEN_TIER",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!(
                    "Paper `{}` cannot use sole anchor tier `{}`.",
                    p.canonical_id,
                    p.trust_tier.as_str()
                ),
            });
        } else if let Err(msg) =
            validate_grade(p.trust_tier, p.grade_confidence, &p.confidence_domains)
        {
            violations.push(Violation {
                code: "INVALID_GRADE_CONFIDENCE",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Paper `{}`: {msg}", p.canonical_id),
            });
        }
        if p.claims.is_empty() {
            violations.push(Violation {
                code: "MISSING_CLAIMS",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Paper `{}` has zero claims.", p.canonical_id),
            });
        }
        if let Some(issue) = find_shallow_prose_issue(&p.summary) {
            violations.push(Violation {
                code: "SHALLOW_OR_TRUNCATED_PROSE",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Paper `{}` summary: {issue}", p.canonical_id),
            });
        }
        if let Some(term) = find_ste_violation(&p.summary) {
            violations.push(Violation {
                code: "FORBIDDEN_STE_STYLE",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!(
                    "Paper `{}` summary contains forbidden STE term `{term}`.",
                    p.canonical_id
                ),
            });
        }
        if !p.limitations.is_empty()
            && let Some(term) = find_ste_violation(&p.limitations)
        {
            violations.push(Violation {
                code: "FORBIDDEN_STE_STYLE",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!(
                    "Paper `{}` limitations contains forbidden STE term `{term}`.",
                    p.canonical_id
                ),
            });
        }
        for artifact in &p.target_artifacts {
            if !root.join(artifact).exists() {
                violations.push(Violation {
                    code: "BROKEN_TARGET_ARTIFACT",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Paper `{}` references missing artifact `{artifact}`.",
                        p.canonical_id
                    ),
                });
            }
        }
        for c in &p.claims {
            if c.claim.trim().is_empty()
                || c.evidence.trim().is_empty()
                || c.sharbh_implication.trim().is_empty()
            {
                violations.push(Violation {
                    code: "MISSING_CLAIMS",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Paper `{}` claim `{}` has empty claim, evidence, or sharbh_implication.",
                        p.canonical_id, c.id
                    ),
                });
            }
            for (field, val) in [
                ("claim", &c.claim),
                ("evidence", &c.evidence),
                ("sharbh_implication", &c.sharbh_implication),
            ] {
                if let Some(issue) = find_shallow_prose_issue(val) {
                    violations.push(Violation {
                        code: "SHALLOW_OR_TRUNCATED_PROSE",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Paper `{}` claim `{}` {field}: {issue}",
                            p.canonical_id, c.id
                        ),
                    });
                }
                if let Some(term) = find_ste_violation(val) {
                    violations.push(Violation {
                        code: "FORBIDDEN_STE_STYLE",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Paper `{}` claim `{}` {field} contains forbidden STE term `{term}`.",
                            p.canonical_id, c.id
                        ),
                    });
                }
            }
            if !root.join(&c.target_artifact).exists() {
                violations.push(Violation {
                    code: "BROKEN_TARGET_ARTIFACT",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Paper `{}` claim `{}` references missing artifact `{}`.",
                        p.canonical_id, c.id, c.target_artifact
                    ),
                });
            }
        }
    }

    // Check rejected ledger overlap and duplicates.
    let mut rejected_ids = HashSet::new();
    for r in &catalog.rejected {
        if !rejected_ids.insert(r.canonical_id.clone()) {
            violations.push(Violation {
                code: "DUPLICATE_ID",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!("Duplicate rejected canonical_id `{}`.", r.canonical_id),
            });
        }
        if admitted_ids.contains(&r.canonical_id) {
            violations.push(Violation {
                code: "ADMITTED_REJECTED_OVERLAP",
                file: CATALOG_REL_PATH.to_owned(),
                message: format!(
                    "ID `{}` appears in both `papers` and `rejected`.",
                    r.canonical_id
                ),
            });
        }
    }

    // Scan research/ directory for forbidden PDFs and untracked markdown files.
    check_research_dir(root, &domain_slugs, &mut violations)?;

    // Check PRISMA-S receipts JSONL.
    check_receipts(root, &mut violations);

    // Check rendered view drift.
    if check_render_drift {
        let expected = render_all(&catalog, &version);
        for (rel, content) in &expected.files {
            let full = root.join(rel);
            match fs::symlink_metadata(&full) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => violations.push(Violation {
                    code: "RENDER_DRIFT",
                    file: rel.clone(),
                    message: format!(
                        "Missing rendered file `{rel}`. Run `cargo xtask research render`."
                    ),
                }),
                Err(e) => {
                    return Err(format!("failed to stat {}: {e}", full.display()));
                }
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    violations.push(Violation {
                        code: "RENDER_DRIFT",
                        file: rel.clone(),
                        message: format!(
                            "Rendered file `{rel}` must be a regular non-symlink file."
                        ),
                    });
                }
                Ok(_) => {
                    let actual = crate::fetch::read_bounded_utf8_nofollow(
                        &full,
                        crate::fetch::MAX_RESEARCH_DOC_BYTES,
                    )?;
                    if actual != *content {
                        violations.push(Violation {
                            code: "RENDER_DRIFT",
                            file: rel.clone(),
                            message: format!(
                                "`{rel}` differs from rendered catalog output. Run `cargo xtask research render`."
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check bare arXiv IDs in research/ Markdown files.
    check_bare_arxiv_in_research(root, &mut violations)?;

    // Optional per-domain paper count, peer-reviewed, recency, relation, multi-claim, and cached-PDF regression gates.
    if opts.min_domain_papers.is_some()
        || opts.min_peer_reviewed_per_domain.is_some()
        || opts.min_recent_per_domain.is_some()
        || opts.min_adopt_per_domain.is_some()
        || opts.min_validate_per_domain.is_some()
        || opts.min_baseline_per_domain.is_some()
        || opts.min_multi_claim_per_domain.is_some()
        || opts.min_cached_pdf_per_domain.is_some()
        || opts.min_threat_per_domain.is_some()
        || opts.min_counterpoint_per_domain.is_some()
        || opts.require_threat_per_domain
        || opts.require_counterpoint_per_domain
    {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        let mut peer_reviewed_counts: HashMap<&str, usize> = HashMap::new();
        let mut recent_counts: HashMap<&str, usize> = HashMap::new();
        let mut adopt_counts: HashMap<&str, usize> = HashMap::new();
        let mut validate_counts: HashMap<&str, usize> = HashMap::new();
        let mut baseline_counts: HashMap<&str, usize> = HashMap::new();
        let mut multi_claim_counts: HashMap<&str, usize> = HashMap::new();
        let mut cached_pdf_counts: HashMap<&str, usize> = HashMap::new();
        let mut threat_counts: HashMap<&str, usize> = HashMap::new();
        let mut counterpoint_counts: HashMap<&str, usize> = HashMap::new();
        for p in &catalog.papers {
            *counts.entry(p.domain.as_str()).or_insert(0) += 1;
            if p.peer_reviewed {
                *peer_reviewed_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if published_year(&p.published).is_some_and(|y| y >= RECENT_CUTOFF_YEAR) {
                *recent_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.relation == SharbhRelation::Adopt {
                *adopt_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.relation == SharbhRelation::Validate {
                *validate_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.relation == SharbhRelation::Baseline {
                *baseline_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.claims.len() >= 2 {
                *multi_claim_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.cache_pdf_sha256.is_some() {
                *cached_pdf_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.relation == SharbhRelation::Threat {
                *threat_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
            if p.relation == SharbhRelation::Counterpoint {
                *counterpoint_counts.entry(p.domain.as_str()).or_insert(0) += 1;
            }
        }
        for d in &catalog.domains {
            let count = counts.get(d.slug.as_str()).copied().unwrap_or(0);
            if let Some(min_papers) = opts.min_domain_papers
                && count < min_papers
            {
                violations.push(Violation {
                    code: "DOMAIN_BELOW_MIN_PAPERS",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Domain `{}` has {count} paper(s), below required minimum {min_papers}.",
                        d.slug
                    ),
                });
            }
            if let Some(min_pr) = opts.min_peer_reviewed_per_domain {
                let pr_count = peer_reviewed_counts
                    .get(d.slug.as_str())
                    .copied()
                    .unwrap_or(0);
                if pr_count < min_pr {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_PEER_REVIEWED",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {pr_count} peer-reviewed paper(s), below required minimum {min_pr}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_recent) = opts.min_recent_per_domain {
                let recent_count = recent_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if recent_count < min_recent {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_RECENT",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {recent_count} paper(s) from {RECENT_CUTOFF_YEAR}+, below required minimum {min_recent}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_adopt) = opts.min_adopt_per_domain {
                let adopt_count = adopt_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if adopt_count < min_adopt {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_ADOPT",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {adopt_count} adopt paper(s), below required minimum {min_adopt}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_validate) = opts.min_validate_per_domain {
                let validate_count = validate_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if validate_count < min_validate {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_VALIDATE",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {validate_count} validate paper(s), below required minimum {min_validate}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_baseline) = opts.min_baseline_per_domain {
                let baseline_count = baseline_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if baseline_count < min_baseline {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_BASELINE",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {baseline_count} baseline paper(s), below required minimum {min_baseline}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_mc) = opts.min_multi_claim_per_domain {
                let mc_count = multi_claim_counts
                    .get(d.slug.as_str())
                    .copied()
                    .unwrap_or(0);
                if mc_count < min_mc {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_MULTI_CLAIM",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {mc_count} multi-claim paper(s), below required minimum {min_mc}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_pdf) = opts.min_cached_pdf_per_domain {
                let pdf_count = cached_pdf_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if pdf_count < min_pdf {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_CACHED_PDF",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {pdf_count} cached PDF(s), below required minimum {min_pdf}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_threat) = opts.min_threat_per_domain {
                let threats = threat_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if threats < min_threat {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_THREAT",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {threats} threat paper(s), below required minimum {min_threat}.",
                            d.slug
                        ),
                    });
                }
            }
            if let Some(min_counterpoint) = opts.min_counterpoint_per_domain {
                let counterpoints = counterpoint_counts
                    .get(d.slug.as_str())
                    .copied()
                    .unwrap_or(0);
                if counterpoints < min_counterpoint {
                    violations.push(Violation {
                        code: "DOMAIN_BELOW_MIN_COUNTERPOINT",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has {counterpoints} counterpoint paper(s), below required minimum {min_counterpoint}.",
                            d.slug
                        ),
                    });
                }
            }
            if opts.require_threat_per_domain && d.axes.iter().any(|a| a == "threat") {
                let threats = threat_counts.get(d.slug.as_str()).copied().unwrap_or(0);
                if threats == 0 {
                    violations.push(Violation {
                        code: "DOMAIN_MISSING_THREAT_AXIS",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` declares required axis `threat` but has 0 threat papers.",
                            d.slug
                        ),
                    });
                }
            }
            if opts.require_counterpoint_per_domain {
                let counterpoints = counterpoint_counts
                    .get(d.slug.as_str())
                    .copied()
                    .unwrap_or(0);
                if counterpoints == 0 {
                    violations.push(Violation {
                        code: "DOMAIN_MISSING_COUNTERPOINT_AXIS",
                        file: CATALOG_REL_PATH.to_owned(),
                        message: format!(
                            "Domain `{}` has 0 counterpoint papers (required >= 1 for epistemic balance).",
                            d.slug
                        ),
                    });
                }
            }
        }
    }

    Ok((catalog, violations))
}

fn check_research_dir(
    root: &Path,
    domain_slugs: &HashSet<String>,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let dir = root.join("research");
    let Some(entries) = open_real_dir_entries(&dir)? else {
        return Ok(());
    };
    let mut visited_entries = 0usize;
    walk_for_pdfs(&dir, root, 0, &mut visited_entries, violations)?;
    for entry in entries.take(MAX_WALK_ENTRIES) {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error: {e}"))?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".md") && name != "README.md" && name != "protocol.md" {
            let stem = name.trim_end_matches(".md");
            if !domain_slugs.contains(stem) {
                violations.push(Violation {
                    code: "UNTRACKED_DOMAIN_BRIEF",
                    file: format!("research/{name}"),
                    message: format!(
                        "Markdown file `research/{name}` is not a registered domain brief."
                    ),
                });
            }
        }
    }
    Ok(())
}

fn walk_for_pdfs(
    dir: &Path,
    root: &Path,
    depth: usize,
    visited_entries: &mut usize,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "directory recursion depth exceeded {MAX_WALK_DEPTH} at {}",
            dir.display()
        ));
    }
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        if *visited_entries >= MAX_WALK_ENTRIES {
            return Err(format!(
                "directory entry traversal exceeded {MAX_WALK_ENTRIES} at {}",
                dir.display()
            ));
        }
        *visited_entries = visited_entries.saturating_add(1);
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error: {e}"))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_for_pdfs(&path, root, depth + 1, visited_entries, violations)?;
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            violations.push(Violation {
                code: "COMMITTED_PDF_FORBIDDEN",
                file: rel,
                message: "Third-party PDF files are forbidden under `research/`. Use `.srx/research-cache/`.".to_owned(),
            });
        }
    }
    Ok(())
}

fn check_receipts(root: &Path, violations: &mut Vec<Violation>) {
    let path = root.join(RECEIPTS_REL_PATH);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Ok(_) | Err(_) => {}
    }
    let rows = match read_jsonl(&path) {
        Ok(r) => r,
        Err(msg) => {
            violations.push(Violation {
                code: "RECEIPT_INVALID",
                file: RECEIPTS_REL_PATH.to_owned(),
                message: msg,
            });
            return;
        }
    };
    for (line_no, val) in rows {
        if val.get_str("schema") != Some(RECEIPT_SCHEMA) {
            violations.push(Violation {
                code: "RECEIPT_INVALID",
                file: RECEIPTS_REL_PATH.to_owned(),
                message: format!("Line {line_no}: expected schema `{RECEIPT_SCHEMA}`."),
            });
        }
        for field in REQUIRED_RECEIPT_FIELDS {
            if val.get(field).is_none() {
                violations.push(Violation {
                    code: "RECEIPT_INVALID",
                    file: RECEIPTS_REL_PATH.to_owned(),
                    message: format!("Line {line_no}: missing required field `{field}`."),
                });
            }
        }
    }
}

fn check_bare_arxiv_in_research(
    root: &Path,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let dir = root.join("research");
    let Some(entries) = open_real_dir_entries(&dir)? else {
        return Ok(());
    };
    for entry in entries.take(MAX_WALK_ENTRIES) {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error: {e}"))?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == PROTOCOL_REL_PATH {
            continue;
        }
        let text =
            crate::fetch::read_bounded_utf8_nofollow(&path, crate::fetch::MAX_RESEARCH_DOC_BYTES)?;
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            if contains_bare_arxiv_id(line) {
                violations.push(Violation {
                    code: "BARE_ARXIV_ID",
                    file: rel.clone(),
                    message: format!("Line {}: write arXiv IDs as clickable links to `https://arxiv.org/abs/<id>`.", idx + 1),
                });
            }
        }
    }
    Ok(())
}

fn contains_bare_arxiv_id(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 9 < bytes.len() {
        let is_pat = bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4] == b'.'
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit();
        if is_pat {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let prefix = &line[..i];
            let linked_url = prefix.ends_with("arxiv.org/abs/")
                || prefix.ends_with("arxiv.org/pdf/")
                || is_inside_doi_prefix(prefix);
            let in_link_text = prefix.ends_with('[') || prefix.ends_with("[`");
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
                let closes = (in_link_text
                    && (after.starts_with("](https://arxiv.org/abs/")
                        || after.starts_with("`](https://arxiv.org/abs/")))
                    || (prefix.contains('[') && after.contains("](https://arxiv.org/abs/"));
                if !closes {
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

pub fn read_version(root: &Path) -> Result<String, String> {
    let text = crate::fetch::read_bounded_utf8_nofollow(
        &root.join("VERSION"),
        crate::fetch::MAX_RESEARCH_DOC_BYTES,
    )?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("VERSION is empty".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Audit arXiv, DOI, RFC, and OpenAlex links across `adr/`, `specs/`, `features/`,
/// `principles/`, and `design/principles.md` against `research/catalog.yaml`.
pub fn audit_repo_citations(root: &Path) -> Result<(usize, Vec<Violation>), String> {
    let catalog = Catalog::load(&root.join(CATALOG_REL_PATH))?;
    let mut known: HashSet<String> = HashSet::new();
    for p in &catalog.papers {
        known.insert(normalize_canonical_id(&p.canonical_id));
        if let Some(doi) = &p.doi {
            known.insert(format!("doi:{}", doi.to_ascii_lowercase()));
        }
    }

    let mut total_checked = 0usize;
    let mut violations = Vec::new();
    let mut files = Vec::new();

    for dir_name in ["adr", "specs", "features", "principles", "design"] {
        let dir = root.join(dir_name);
        let Some(entries) = open_real_dir_entries(&dir)? else {
            continue;
        };
        let mut dir_files = Vec::new();
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type error: {e}"))?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("md") {
                if dir_name == "features"
                    && path.file_name().and_then(|n| n.to_str()) == Some("unified.md")
                {
                    continue;
                }
                dir_files.push(path);
            }
        }
        dir_files.sort();
        files.extend(dir_files);
    }

    for path in files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text =
            crate::fetch::read_bounded_utf8_nofollow(&path, crate::fetch::MAX_RESEARCH_DOC_BYTES)?;
        let mut fence_char: Option<char> = None;
        let mut fence_len = 0usize;
        for (idx, line) in text.lines().enumerate() {
            if update_fence_state(line, &mut fence_char, &mut fence_len) || fence_char.is_some() {
                continue;
            }
            for cid in extract_citation_ids(line) {
                total_checked += 1;
                let norm = normalize_canonical_id(&cid);
                if !known.contains(&norm) {
                    violations.push(Violation {
                        code: "UNCITED_IN_CATALOG",
                        file: rel.clone(),
                        message: format!(
                            "Line {}: citation `{cid}` is missing from `{CATALOG_REL_PATH}`.",
                            idx + 1
                        ),
                    });
                }
            }
        }
    }

    Ok((total_checked, violations))
}

fn update_fence_state(line: &str, fence_char: &mut Option<char>, fence_len: &mut usize) -> bool {
    let trimmed = line.trim_start();
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if first != '`' && first != '~' {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return false;
    }
    match *fence_char {
        None => {
            *fence_char = Some(first);
            *fence_len = count;
            true
        }
        Some(active) if active == first && count >= *fence_len => {
            let rest = trimmed[count * first.len_utf8()..].trim();
            if rest.is_empty() {
                *fence_char = None;
                *fence_len = 0;
                true
            } else {
                false
            }
        }
        Some(_) => false,
    }
}

fn normalize_canonical_id(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("arxiv:") {
        format!("arxiv:{}", strip_arxiv_version(rest).to_ascii_lowercase())
    } else if let Some(rest) = raw.strip_prefix("doi:") {
        format!("doi:{}", rest.to_ascii_lowercase())
    } else if let Some(rest) = raw.strip_prefix("rfc:") {
        format!("rfc:{}", rest.trim())
    } else if let Some(rest) = raw.strip_prefix("openalex:") {
        format!("openalex:{}", rest.to_ascii_uppercase())
    } else {
        raw.to_ascii_lowercase()
    }
}

fn extract_citation_ids(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in [
        "https://arxiv.org/abs/",
        "https://arxiv.org/pdf/",
        "https://doi.org/",
        "https://openalex.org/",
        "https://www.rfc-editor.org/rfc/rfc",
    ] {
        let mut rest = line;
        while let Some(pos) = rest.find(prefix) {
            let after = &rest[pos + prefix.len()..];
            let end = if prefix == "https://doi.org/" {
                scan_doi_end(after)
            } else {
                after
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, ')' | ']' | '>' | '"' | '\'' | '`' | ',' | ';')
                    })
                    .unwrap_or(after.len())
            };
            let raw = after[..end].trim_end_matches('.');
            if !raw.is_empty() {
                if prefix.contains("arxiv.org/") {
                    let clean = raw.trim_end_matches(".pdf");
                    out.push(format!("arxiv:{}", strip_arxiv_version(clean)));
                } else if prefix == "https://doi.org/" {
                    out.push(format!("doi:{}", raw.to_ascii_lowercase()));
                } else if prefix == "https://openalex.org/" {
                    let clean = raw.trim_end_matches('/');
                    if clean.starts_with('W') && clean[1..].bytes().all(|b| b.is_ascii_digit()) {
                        out.push(format!("openalex:{}", clean.to_ascii_uppercase()));
                    }
                } else if prefix == "https://www.rfc-editor.org/rfc/rfc" {
                    let digits: String = raw.chars().take_while(char::is_ascii_digit).collect();
                    if !digits.is_empty() {
                        out.push(format!("rfc:{digits}"));
                    }
                }
            }
            rest = &after[end..];
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainCoverage {
    pub total: usize,
    pub cited: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoverageCheckOptions {
    pub require_spec_evidence: bool,
    pub require_feature_evidence: bool,
    pub require_adr_evidence: bool,
    pub require_principle_evidence: bool,
    pub require_design_evidence: bool,
    pub min_cited_pct: Option<usize>,
    pub min_domain_cited_pct: Option<usize>,
}

impl CoverageCheckOptions {
    pub fn strict() -> Self {
        Self {
            require_spec_evidence: true,
            require_feature_evidence: true,
            require_adr_evidence: true,
            require_principle_evidence: true,
            require_design_evidence: true,
            min_cited_pct: Some(95),
            min_domain_cited_pct: Some(90),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageReport {
    pub total_papers: usize,
    pub cited_papers: usize,
    pub uncited_papers: usize,
    pub by_domain: BTreeMap<String, DomainCoverage>,
    pub active_specs: usize,
    pub specs_with_evidence: usize,
    pub specs_missing_evidence: Vec<String>,
    pub subsystem_features: usize,
    pub features_with_evidence: usize,
    pub features_missing_evidence: Vec<String>,
    pub active_adrs: usize,
    pub adrs_with_evidence: usize,
    pub adrs_missing_evidence: Vec<String>,
    pub active_principles: usize,
    pub principles_with_evidence: usize,
    pub principles_missing_evidence: Vec<String>,
    pub active_design: usize,
    pub design_with_evidence: usize,
    pub design_missing_evidence: Vec<String>,
}

/// Audit bidirectional coverage from `research/catalog.yaml` into normative docs
/// and enforce `## Research Evidence Base` on active crate specs.
pub fn audit_repo_coverage(
    root: &Path,
    require_spec_evidence: bool,
) -> Result<(CoverageReport, Vec<Violation>), String> {
    audit_repo_coverage_with_options(
        root,
        CoverageCheckOptions {
            require_spec_evidence,
            ..CoverageCheckOptions::default()
        },
    )
}

/// Audit bidirectional coverage with configurable spec, feature, and percent floors.
pub fn audit_repo_coverage_with_options(
    root: &Path,
    opts: CoverageCheckOptions,
) -> Result<(CoverageReport, Vec<Violation>), String> {
    let catalog = Catalog::load(&root.join(CATALOG_REL_PATH))?;
    let mut id_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, p) in catalog.papers.iter().enumerate() {
        id_to_idx.insert(normalize_canonical_id(&p.canonical_id), idx);
        if let Some(doi) = &p.doi {
            id_to_idx.insert(format!("doi:{}", doi.to_ascii_lowercase()), idx);
        }
    }

    let mut cited_indices: HashSet<usize> = HashSet::new();
    let mut report = CoverageReport {
        total_papers: catalog.papers.len(),
        ..CoverageReport::default()
    };
    for d in &catalog.domains {
        report
            .by_domain
            .insert(d.slug.clone(), DomainCoverage::default());
    }
    let mut violations = Vec::new();

    for dir_name in ["adr", "specs", "features", "principles", "design"] {
        let dir = root.join(dir_name);
        let Some(entries) = open_real_dir_entries(&dir)? else {
            continue;
        };
        let mut dir_files = Vec::new();
        for entry in entries.take(MAX_WALK_ENTRIES) {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type error: {e}"))?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("md") {
                if dir_name == "features"
                    && path.file_name().and_then(|n| n.to_str()) == Some("unified.md")
                {
                    continue;
                }
                dir_files.push(path);
            }
        }
        dir_files.sort();

        for path in dir_files {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let text = crate::fetch::read_bounded_utf8_nofollow(
                &path,
                crate::fetch::MAX_RESEARCH_DOC_BYTES,
            )?;
            let is_pointer_stub = text
                .lines()
                .take(20)
                .any(|line| line.contains("Active Pointer"));
            let mut fence_char: Option<char> = None;
            let mut fence_len = 0usize;
            let mut has_evidence_heading = false;
            let mut has_principle_evidence_heading = false;
            let mut has_catalog_citation = false;
            for line in text.lines() {
                if update_fence_state(line, &mut fence_char, &mut fence_len) || fence_char.is_some()
                {
                    continue;
                }
                let trimmed = line.trim();
                if trimmed == "## Research Evidence Base" {
                    has_evidence_heading = true;
                    has_principle_evidence_heading = true;
                } else if trimmed == "## 6. Evidence Base" {
                    has_principle_evidence_heading = true;
                }
                for cid in extract_citation_ids(line) {
                    let norm = normalize_canonical_id(&cid);
                    if let Some(&idx) = id_to_idx.get(&norm) {
                        cited_indices.insert(idx);
                        has_catalog_citation = true;
                    }
                }
            }
            if dir_name == "specs" && file_name != "README.md" && !is_pointer_stub {
                report.active_specs += 1;
                if has_evidence_heading && has_catalog_citation {
                    report.specs_with_evidence += 1;
                } else {
                    report.specs_missing_evidence.push(rel.clone());
                    if opts.require_spec_evidence {
                        violations.push(Violation {
                            code: "SPEC_MISSING_EVIDENCE_BASE",
                            file: rel,
                            message: "Active spec requires `## Research Evidence Base` with at least one catalog citation.".to_owned(),
                        });
                    }
                }
            } else if dir_name == "features"
                && !matches!(
                    file_name,
                    "README.md" | "matrix.md" | "freeze.md" | "unified.md" | "wishlist.md"
                )
            {
                report.subsystem_features += 1;
                if has_evidence_heading && has_catalog_citation {
                    report.features_with_evidence += 1;
                } else {
                    report.features_missing_evidence.push(rel.clone());
                    if opts.require_feature_evidence {
                        violations.push(Violation {
                            code: "FEATURE_MISSING_EVIDENCE_BASE",
                            file: rel,
                            message: "Subsystem feature spec requires `## Research Evidence Base` with at least one catalog citation.".to_owned(),
                        });
                    }
                }
            } else if dir_name == "adr" && file_name != "README.md" && !is_pointer_stub {
                report.active_adrs += 1;
                if has_evidence_heading && has_catalog_citation {
                    report.adrs_with_evidence += 1;
                } else {
                    report.adrs_missing_evidence.push(rel.clone());
                    if opts.require_adr_evidence {
                        violations.push(Violation {
                            code: "ADR_MISSING_EVIDENCE_BASE",
                            file: rel,
                            message: "Active ADR requires `## Research Evidence Base` with at least one catalog citation.".to_owned(),
                        });
                    }
                }
            } else if dir_name == "principles" && file_name != "README.md" && !is_pointer_stub {
                report.active_principles += 1;
                if has_principle_evidence_heading && has_catalog_citation {
                    report.principles_with_evidence += 1;
                } else {
                    report.principles_missing_evidence.push(rel.clone());
                    if opts.require_principle_evidence {
                        violations.push(Violation {
                            code: "PRINCIPLE_MISSING_EVIDENCE_BASE",
                            file: rel,
                            message: "Core principle requires `## 6. Evidence Base` or `## Research Evidence Base` with at least one catalog citation.".to_owned(),
                        });
                    }
                }
            } else if dir_name == "design" && file_name != "README.md" && !is_pointer_stub {
                report.active_design += 1;
                if has_evidence_heading && has_catalog_citation {
                    report.design_with_evidence += 1;
                } else {
                    report.design_missing_evidence.push(rel.clone());
                    if opts.require_design_evidence {
                        violations.push(Violation {
                            code: "DESIGN_MISSING_EVIDENCE_BASE",
                            file: rel,
                            message: "Active design doc requires `## Research Evidence Base` with at least one catalog citation.".to_owned(),
                        });
                    }
                }
            }
        }
    }

    for (idx, p) in catalog.papers.iter().enumerate() {
        let cov = report.by_domain.entry(p.domain.clone()).or_default();
        cov.total += 1;
        if cited_indices.contains(&idx) {
            cov.cited += 1;
        }
    }
    report.cited_papers = cited_indices.len();
    report.uncited_papers = report.total_papers.saturating_sub(report.cited_papers);

    if let Some(min_pct) = opts.min_cited_pct
        && report.total_papers > 0
        && report.cited_papers * 100 < min_pct * report.total_papers
    {
        let actual_pct = (report.cited_papers as f64) * 100.0 / (report.total_papers as f64);
        violations.push(Violation {
            code: "CATALOG_BELOW_MIN_CITED_PCT",
            file: CATALOG_REL_PATH.to_owned(),
            message: format!(
                "Catalog cites {}/{} paper(s) ({actual_pct:.1}%), below required minimum {min_pct}%.",
                report.cited_papers, report.total_papers
            ),
        });
    }
    if let Some(min_dom_pct) = opts.min_domain_cited_pct {
        for (dom, cov) in &report.by_domain {
            if cov.total > 0 && cov.cited * 100 < min_dom_pct * cov.total {
                let actual_pct = (cov.cited as f64) * 100.0 / (cov.total as f64);
                violations.push(Violation {
                    code: "DOMAIN_BELOW_MIN_CITED_PCT",
                    file: CATALOG_REL_PATH.to_owned(),
                    message: format!(
                        "Domain `{dom}` cites {}/{} paper(s) ({actual_pct:.1}%), below required minimum {min_dom_pct}%.",
                        cov.cited, cov.total
                    ),
                });
            }
        }
    }

    Ok((report, violations))
}

fn scan_doi_end(after: &str) -> usize {
    let mut paren_depth = 0usize;
    for (idx, ch) in after.char_indices() {
        if ch.is_whitespace() || matches!(ch, ']' | '>' | '"' | '\'' | '`' | ',' | ';') {
            return idx;
        }
        if ch == '(' {
            paren_depth += 1;
        } else if ch == ')' {
            if paren_depth == 0 {
                return idx;
            }
            paren_depth -= 1;
        }
    }
    after.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_for_pdfs_enforces_entry_cap_and_rejects_symlink_dir() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-research-check-cap-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(dir.join("empty-subdir")) {
            panic!("mkdir failed: {e}");
        }

        let mut visited = MAX_WALK_ENTRIES;
        let mut violations = Vec::new();
        assert!(walk_for_pdfs(&dir, &dir, 0, &mut visited, &mut violations).is_err());

        let missing = dir.join("does-not-exist");
        assert!(matches!(open_real_dir_entries(&missing), Ok(None)));

        #[cfg(unix)]
        {
            let link = dir.join("symlink-research");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(open_real_dir_entries(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
