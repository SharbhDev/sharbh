//! Deterministic generators for all committed `research/` views from `catalog.yaml`.

use crate::json::JsonValue;
use crate::model::{
    BIBTEX_REL_PATH, Catalog, DomainSpec, PAPERS_YAML_REL_PATH, PaperRecord, README_REL_PATH,
    SourceChannel,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path};

#[derive(Debug, Clone)]
pub struct RenderedViews {
    pub files: BTreeMap<String, String>,
}

pub fn render_all(catalog: &Catalog, version: &str) -> RenderedViews {
    let mut files = BTreeMap::new();
    files.insert(README_REL_PATH.to_owned(), render_readme(catalog, version));
    for domain in &catalog.domains {
        let rel = format!("research/{}.md", domain.slug);
        files.insert(rel, render_domain_brief(catalog, domain, version));
    }
    files.insert(PAPERS_YAML_REL_PATH.to_owned(), render_papers_yaml(catalog));
    files.insert(BIBTEX_REL_PATH.to_owned(), render_bibtex(catalog));
    RenderedViews { files }
}

fn is_line_separator(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}')
}

fn validate_rendered_rel_path(rel: &str) -> Result<(), String> {
    if !rel.starts_with("research/")
        || rel.contains('\\')
        || rel.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || is_line_separator(c)
                || crate::fetch::is_invisible_format(c)
        })
        || !Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg.ends_with('.') || seg.ends_with(' '))
    {
        return Err(format!("invalid rendered relative path: `{rel}`"));
    }
    Ok(())
}

pub fn write_rendered_views(
    root: &Path,
    catalog: &Catalog,
    version: &str,
) -> Result<Vec<String>, String> {
    for domain in &catalog.domains {
        crate::fetch::validate_domain_slug(&domain.slug)?;
    }
    crate::fetch::reject_if_symlink(&root.join("research"))?;
    let views = render_all(catalog, version);
    let mut written = Vec::new();
    for (rel, content) in &views.files {
        validate_rendered_rel_path(rel)?;
        let full = root.join(rel);
        crate::fetch::reject_if_symlink(&full)?;
        let unchanged = match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("failed to stat {}: {e}", full.display())),
            Ok(_) => {
                crate::fetch::read_bounded_utf8_nofollow(
                    &full,
                    crate::fetch::MAX_RESEARCH_DOC_BYTES,
                )? == *content
            }
        };
        if !unchanged {
            crate::fetch::write_file_atomic(&full, content.as_bytes())?;
            written.push(rel.clone());
        }
    }
    Ok(written)
}

fn sorted_papers_for_domain<'a>(catalog: &'a Catalog, domain_slug: &str) -> Vec<&'a PaperRecord> {
    let mut list: Vec<&PaperRecord> = catalog
        .papers
        .iter()
        .filter(|p| p.domain == domain_slug)
        .collect();
    list.sort_by(|a, b| {
        b.published
            .cmp(&a.published)
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    list
}

fn sorted_all_papers(catalog: &Catalog) -> Vec<&PaperRecord> {
    let mut domain_rank: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, d) in catalog.domains.iter().enumerate() {
        domain_rank.insert(d.slug.as_str(), idx);
    }
    let mut list: Vec<&PaperRecord> = catalog.papers.iter().collect();
    list.sort_by(|a, b| {
        let ra = domain_rank.get(a.domain.as_str()).copied().unwrap_or(999);
        let rb = domain_rank.get(b.domain.as_str()).copied().unwrap_or(999);
        ra.cmp(&rb)
            .then_with(|| b.published.cmp(&a.published))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    list
}

fn sanitize_inline_code(input: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(&input.replace(is_line_separator, " "));
    cleaned.replace('`', "'").replace('|', "\\|")
}

fn sanitize_markdown_url(raw: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(raw);
    let trimmed = cleaned.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return "#".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_whitespace() || is_line_separator(ch) || ch == '\\' {
            continue;
        }
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '"' => out.push_str("%22"),
            '|' => out.push_str("%7C"),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_rel_link(raw: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return "#".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_whitespace() || is_line_separator(ch) {
            continue;
        }
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '"' => out.push_str("%22"),
            '|' => out.push_str("%7C"),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_arxiv_id(raw: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(raw);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '/') {
            out.push(ch);
        }
    }
    out
}

fn paper_id_link(p: &PaperRecord) -> String {
    let label = sanitize_inline_code(&p.pinned_id);
    match p.channel {
        SourceChannel::Arxiv => {
            let safe_id = sanitize_arxiv_id(&p.pinned_id);
            format!("[`{label}`](https://arxiv.org/abs/{safe_id})")
        }
        _ => format!("[`{label}`]({})", sanitize_markdown_url(&p.abs_url)),
    }
}

fn paper_links_cell(p: &PaperRecord) -> String {
    let primary = match p.channel {
        SourceChannel::Arxiv => {
            let safe_id = sanitize_arxiv_id(&p.pinned_id);
            format!("[Abstract](https://arxiv.org/abs/{safe_id})")
        }
        _ => format!("[Source]({})", sanitize_markdown_url(&p.abs_url)),
    };
    match &p.pdf_url {
        Some(pdf) => format!("{primary} / [PDF]({})", sanitize_markdown_url(pdf)),
        None => primary,
    }
}

fn format_authors_short(authors: &[String]) -> String {
    if authors.is_empty() {
        return "—".to_owned();
    }
    if authors.len() <= 3 {
        authors.join(", ")
    } else {
        format!("{}, {}, {} et al.", authors[0], authors[1], authors[2])
    }
}

fn render_readme(catalog: &Catalog, version: &str) -> String {
    let mut out = String::new();
    let paper_count = catalog.papers.len();
    let domain_count = catalog.domains.len();
    let rejected_count = catalog.rejected.len();
    let total_claims: usize = catalog.papers.iter().map(|p| p.claims.len()).sum();
    let cached_pdfs = catalog
        .papers
        .iter()
        .filter(|p| p.cache_pdf_sha256.is_some())
        .count();

    let _ = writeln!(out, "# Sharbh Research Index");
    let _ = writeln!(out);
    let _ = writeln!(out, "* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)");
    let _ = writeln!(out, "* **Date:** {}", catalog.updated);
    let _ = writeln!(out, "* **Version:** `{version}`");
    let _ = writeln!(out, "* **Status:** Verified Literature Catalog");
    let _ = writeln!(
        out,
        "* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "<!-- srx:sync:start:research_index_summary -->");
    let _ = writeln!(
        out,
        "* **Version:** `{version}` | **Verified Papers:** {paper_count} | **Domain Briefs:** {domain_count}"
    );
    let _ = writeln!(out, "<!-- srx:sync:end:research_index_summary -->");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "This directory holds Sharbh's verified academic literature catalog, claim-to-architecture briefs, PRISMA-S discovery receipts, and BibTeX bibliography. `srx-research` generates this index and all domain briefs from [catalog.yaml](./catalog.yaml)."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "> [!IMPORTANT]");
    let _ = writeln!(
        out,
        "> Follow [protocol.md](./protocol.md) for all admissions. Check each paper license before reuse or redistribution. Sharbh commits zero third-party PDF files; local full-text cache files stay under gitignored `.srx/research-cache/`."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Domain-to-Component Map");
    let _ = writeln!(out);
    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "flowchart LR");
    for (idx, d) in catalog.domains.iter().enumerate() {
        let num = idx + 1;
        let comps = d.components.join(", ");
        let _ = writeln!(
            out,
            "    D{num}[\"{}\"] --> C{num}[\"{}\"]",
            sanitize_mermaid(&d.title),
            sanitize_mermaid(&comps)
        );
    }
    let _ = writeln!(out, "```");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Domain Registry and Coverage");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Brief | Domain | Sharbh Specs and ADRs | Papers |");
    let _ = writeln!(out, "| :--- | :--- | :--- | ---: |");
    for d in &catalog.domains {
        let count = catalog.papers.iter().filter(|p| p.domain == d.slug).count();
        let mut refs: Vec<String> = Vec::new();
        for s in &d.specs {
            let label = sanitize_inline_code(s);
            let href = sanitize_rel_link(s);
            refs.push(format!("[`{label}`](../{href})"));
        }
        for a in &d.adrs {
            let label = sanitize_inline_code(a);
            let href = sanitize_rel_link(a);
            refs.push(format!("[`{label}`](../{href})"));
        }
        let refs_joined = if refs.is_empty() {
            "—".to_owned()
        } else {
            refs.join(", ")
        };
        let _ = writeln!(
            out,
            "| [{}.md](./{}.md) | {} | {} | {} |",
            d.slug,
            d.slug,
            sanitize_table(&d.title),
            refs_joined,
            count
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Mechanism and Data Files");
    let _ = writeln!(out);
    let _ = writeln!(out, "| File | Purpose |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(
        out,
        "| [protocol.md](./protocol.md) | Research protocol, Trust Ladder, GRADE rubric, stopping rule, and query packs |"
    );
    let _ = writeln!(
        out,
        "| [catalog.yaml](./catalog.yaml) | Single authoritative catalog ({paper_count} admitted, {total_claims} claims, {cached_pdfs} cached PDFs, {rejected_count} rejected, {} swept windows) |",
        catalog.swept.len()
    );
    let _ = writeln!(
        out,
        "| [receipts.jsonl](./receipts.jsonl) | Append-only PRISMA-S discovery receipt ledger |"
    );
    let _ = writeln!(
        out,
        "| [papers.yaml](./papers.yaml) | Flat machine-readable paper export ({paper_count} entries) |"
    );
    let _ = writeln!(
        out,
        "| [references.bib](./references.bib) | Deterministic BibTeX bibliography ({paper_count} entries) |"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Window Coverage Ledger");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Window | Run | Battery | Domains | Hits | Admitted | Rejected | Notes |"
    );
    let _ = writeln!(
        out,
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- |"
    );
    for w in &catalog.swept {
        let domains = if w.domains.is_empty() {
            "all".to_owned()
        } else {
            w.domains.join(", ")
        };
        let _ = writeln!(
            out,
            "| `{}..{}` | `{}` | `{}` | {} | {} | {} | {} | {} |",
            w.from,
            w.to,
            w.run,
            w.battery,
            sanitize_table(&domains),
            w.hits_evaluated,
            w.admitted,
            w.rejected,
            sanitize_table(&w.notes)
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## Master Paper Catalog ({paper_count} Verified Papers)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| ID | Published | Domain | Tier / GRADE | Relation | Venue | Title |"
    );
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
    for p in sorted_all_papers(catalog) {
        let _ = writeln!(
            out,
            "| {} | {} | [{}](./{}.md) | `{}` / `{}` | `{}` | {} | {} |",
            paper_id_link(p),
            p.published,
            p.domain,
            p.domain,
            p.trust_tier.as_str(),
            p.grade_confidence.as_str(),
            p.relation.as_str(),
            sanitize_table(&p.venue),
            sanitize_table(&p.title)
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Rejected and Negative-Dedup Ledger");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "The catalog tracks **{rejected_count}** rejected entries in [catalog.yaml](./catalog.yaml) so future sweeps do not re-triage off-domain or disqualified papers."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Cross-References");
    let _ = writeln!(out);
    let _ = writeln!(out, "* [Root README](../README.md)");
    let _ = writeln!(out, "* [Research Protocol](./protocol.md)");
    let _ = writeln!(out, "* [Sharbh Concept Brief](../design/sharbh.md)");
    let _ = writeln!(out, "* [ADR Index](../adr/README.md)");
    let _ = writeln!(
        out,
        "* [Normative Specifications Index](../specs/README.md)"
    );
    let _ = writeln!(out, "* [Dossier Catalog Index](../dossiers/README.md)");
    out
}

fn render_domain_brief(catalog: &Catalog, domain: &DomainSpec, version: &str) -> String {
    let papers = sorted_papers_for_domain(catalog, &domain.slug);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "# {}",
        crate::fetch::sanitize_terminal_text(&domain.title)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)");
    let _ = writeln!(out, "* **Version:** `{version}`");
    let _ = writeln!(
        out,
        "* **Status:** Verified Literature Brief ({} papers)",
        papers.len()
    );
    let _ = writeln!(
        out,
        "* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)"
    );
    let _ = writeln!(
        out,
        "* **Sharbh Components:** `{}`",
        domain.components.join(", ")
    );
    let _ = writeln!(
        out,
        "* **Catalog Source:** [catalog.yaml](./catalog.yaml) (generated by `srx-research`)"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Scope and Architectural Alignment");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        crate::fetch::sanitize_terminal_text(&domain.scope)
    );
    let _ = writeln!(out);
    if !domain.axes.is_empty() {
        let _ = writeln!(
            out,
            "**Required Coverage Axes:** `{}`.",
            domain.axes.join("`, `")
        );
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "## Verified Literature");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| ID | Published | Tier / GRADE | Relation | Venue | Title | Authors | Links |"
    );
    let _ = writeln!(
        out,
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
    );
    for p in &papers {
        let _ = writeln!(
            out,
            "| {} | {} | `{}` / `{}` | `{}` | {} | {} | {} | {} |",
            paper_id_link(p),
            p.published,
            p.trust_tier.as_str(),
            p.grade_confidence.as_str(),
            p.relation.as_str(),
            sanitize_table(&p.venue),
            sanitize_table(&p.title),
            sanitize_table(&format_authors_short(&p.authors)),
            paper_links_cell(p)
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Claim-to-Architecture Map");
    for p in &papers {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "### {} — {}",
            paper_id_link(p),
            crate::fetch::sanitize_terminal_text(&p.title)
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "* **Assessment:** Tier `{}` | Adjudication `{}` | Liveness `{}` | GRADE `{}` (`{}`) | Relation `{}`",
            p.trust_tier.as_str(),
            p.adjudication.as_str(),
            p.liveness.as_str(),
            p.grade_confidence.as_str(),
            p.confidence_domains.join(", "),
            p.relation.as_str()
        );
        let _ = writeln!(
            out,
            "* **Summary:** {}",
            crate::fetch::sanitize_terminal_text(&p.summary)
        );
        for c in &p.claims {
            let _ = writeln!(
                out,
                "* **Claim {}:** {} **Evidence:** {} **Sharbh Implication:** {} ([`{}`](../{}))",
                crate::fetch::sanitize_terminal_text(&c.id),
                crate::fetch::sanitize_terminal_text(&c.claim),
                crate::fetch::sanitize_terminal_text(&c.evidence),
                crate::fetch::sanitize_terminal_text(&c.sharbh_implication),
                sanitize_inline_code(&c.target_artifact),
                sanitize_rel_link(&c.target_artifact)
            );
        }
        if !p.limitations.is_empty() {
            let _ = writeln!(
                out,
                "* **Limitations:** {}",
                crate::fetch::sanitize_terminal_text(&p.limitations)
            );
        }
        if let Some(sha) = &p.cache_pdf_sha256 {
            let short_sha = sha.get(..16).unwrap_or(sha.as_str());
            let _ = writeln!(
                out,
                "* **Local Cache Verification:** PDF SHA-256 `{short_sha}` (verified locally under gitignored `.srx/research-cache/`)"
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Cross-References");
    let _ = writeln!(out);
    let _ = writeln!(out, "* [Research Index](./README.md)");
    let _ = writeln!(out, "* [Research Protocol](./protocol.md)");
    let _ = writeln!(out, "* [BibTeX Bibliography](./references.bib)");
    for s in &domain.specs {
        let _ = writeln!(out, "* [Specification: `{s}`](../{s})");
    }
    for a in &domain.adrs {
        let _ = writeln!(out, "* [ADR: `{a}`](../{a})");
    }
    let _ = writeln!(out, "* [Sharbh Concept Brief](../design/sharbh.md)");
    out
}

fn render_papers_yaml(catalog: &Catalog) -> String {
    let mut arr = Vec::new();
    for p in sorted_all_papers(catalog) {
        let mut obj = JsonValue::empty_object();
        obj.set("id", JsonValue::String(p.pinned_id.clone()));
        obj.set("canonical_id", JsonValue::String(p.canonical_id.clone()));
        obj.set("channel", JsonValue::String(p.channel.as_str().to_owned()));
        obj.set("title", JsonValue::String(p.title.clone()));
        obj.set("authors", JsonValue::string_array(&p.authors));
        obj.set("published", JsonValue::String(p.published.clone()));
        obj.set("venue", JsonValue::String(p.venue.clone()));
        obj.set("peer_reviewed", JsonValue::Bool(p.peer_reviewed));
        obj.set(
            "primary_category",
            JsonValue::String(p.primary_category.clone()),
        );
        obj.set("abs_url", JsonValue::String(p.abs_url.clone()));
        obj.set("pdf_url", JsonValue::opt_string(p.pdf_url.as_deref()));
        obj.set("doi", JsonValue::opt_string(p.doi.as_deref()));
        obj.set("domain", JsonValue::String(p.domain.clone()));
        obj.set("subdomain", JsonValue::String(p.subdomain.clone()));
        obj.set(
            "trust_tier",
            JsonValue::String(p.trust_tier.as_str().to_owned()),
        );
        obj.set(
            "grade_confidence",
            JsonValue::String(p.grade_confidence.as_str().to_owned()),
        );
        obj.set(
            "relation",
            JsonValue::String(p.relation.as_str().to_owned()),
        );
        obj.set(
            "sharbh_components",
            JsonValue::String(p.sharbh_components.join(", ")),
        );
        obj.set("summary", JsonValue::String(p.summary.clone()));
        arr.push(obj);
    }
    crate::yaml::to_yaml_pretty(&JsonValue::Array(arr))
}

fn render_bibtex(catalog: &Catalog) -> String {
    let mut papers: Vec<&PaperRecord> = catalog.papers.iter().collect();
    papers.sort_by_key(|a| a.bibtex_key());

    let mut out = String::new();
    let _ = writeln!(
        out,
        "% Generated deterministically from research/catalog.yaml by srx-research."
    );
    let _ = writeln!(out, "% Do not edit manually.");
    for p in papers {
        let key = sanitize_bibtex_key(&p.bibtex_key());
        let entry_type = match p.channel {
            SourceChannel::IetfRfc | SourceChannel::TechReport => "techreport",
            SourceChannel::Arxiv | SourceChannel::OpenReview => "misc",
            SourceChannel::Doi | SourceChannel::Proceedings => {
                if p.venue.to_ascii_lowercase().contains("journal")
                    || p.venue.to_ascii_lowercase().contains("transactions")
                    || p.venue.to_ascii_lowercase().contains("toplas")
                    || p.venue.to_ascii_lowercase().contains("software: practice")
                    || p.venue
                        .to_ascii_lowercase()
                        .contains("proceedings of the acm")
                {
                    "article"
                } else {
                    "inproceedings"
                }
            }
        };
        let year = p
            .published
            .get(..4)
            .filter(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or("2026");
        let authors = p
            .authors
            .iter()
            .map(|a| escape_bibtex(a))
            .collect::<Vec<_>>()
            .join(" and ");
        let _ = writeln!(out);
        let _ = writeln!(out, "@{entry_type}{{{key},");
        let _ = writeln!(out, "  title = {{{{{}}}}},", escape_bibtex(&p.title));
        let _ = writeln!(out, "  author = {{{authors}}},");
        let _ = writeln!(out, "  year = {{{year}}},");
        match entry_type {
            "article" => {
                let _ = writeln!(out, "  journal = {{{}}},", escape_bibtex(&p.venue));
            }
            "inproceedings" => {
                let _ = writeln!(out, "  booktitle = {{{}}},", escape_bibtex(&p.venue));
            }
            "techreport" => {
                let _ = writeln!(out, "  institution = {{{}}},", escape_bibtex(&p.venue));
                let _ = writeln!(out, "  number = {{{}}},", escape_bibtex(&p.pinned_id));
            }
            _ => {
                if p.channel == SourceChannel::Arxiv {
                    let _ = writeln!(out, "  eprint = {{{}}},", escape_bibtex(&p.pinned_id));
                    let _ = writeln!(out, "  archivePrefix = {{arXiv}},");
                    if !p.primary_category.is_empty() {
                        let _ = writeln!(
                            out,
                            "  primaryClass = {{{}}},",
                            escape_bibtex(&p.primary_category)
                        );
                    }
                } else {
                    let _ = writeln!(out, "  howpublished = {{{}}},", escape_bibtex(&p.venue));
                }
            }
        }
        if let Some(doi) = &p.doi {
            let _ = writeln!(out, "  doi = {{{}}},", escape_bibtex(doi));
        }
        let safe_url = crate::fetch::sanitize_terminal_text(&p.abs_url)
            .replace(is_line_separator, "")
            .replace(['\\', '%'], "")
            .replace('{', "\\{")
            .replace('}', "\\}");
        let _ = writeln!(out, "  url = {{{safe_url}}}");
        let _ = writeln!(out, "}}");
    }
    out
}

fn sanitize_bibtex_key(raw: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(raw);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':') {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "entry".to_owned()
    } else {
        out
    }
}

fn sanitize_table(input: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(&input.replace(is_line_separator, " "));
    cleaned.replace('|', "\\|")
}

fn sanitize_mermaid(input: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(&input.replace(is_line_separator, " "));
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '"' => out.push('\''),
            '<' | '>' | '`' => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_bibtex(input: &str) -> String {
    let cleaned = crate::fetch::sanitize_terminal_text(&input.replace(is_line_separator, " "));
    cleaned
        .replace('\\', "")
        .replace('{', "\\{")
        .replace('}', "\\}")
        .replace('&', "\\&")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('#', "\\#")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Adjudication, CATALOG_SCHEMA, ClaimCard, GradeConfidence, Liveness, SharbhRelation,
        TrustTier,
    };

    #[test]
    fn sanitize_markdown_url_blocks_schemes_and_encodes_delimiters() {
        assert_eq!(sanitize_markdown_url("javascript:alert(1)"), "#");
        assert_eq!(sanitize_markdown_url("data:text/html,hi"), "#");
        assert_eq!(
            sanitize_markdown_url("https://example.org/p(1)|x\u{2028}y"),
            "https://example.org/p%281%29%7Cxy"
        );
        assert_eq!(sanitize_rel_link("../etc/passwd"), "#");
        assert_eq!(sanitize_rel_link("specs/a(1).md"), "specs/a%281%29.md");
    }

    #[test]
    fn sanitize_mermaid_and_bibtex_block_fence_and_brace_breakouts() {
        assert!(!sanitize_mermaid("ok```\u{2028}evil").contains('`'));
        assert!(!sanitize_mermaid("ok\u{2028}line").contains('\u{2028}'));
        assert_eq!(sanitize_bibtex_key("k,evil}\n"), "kevil");
        assert_eq!(sanitize_bibtex_key("!!!"), "entry");
    }

    #[test]
    fn render_all_sanitizes_urls_years_and_claims() {
        let paper = PaperRecord {
            canonical_id: "doi:10.1/test".to_owned(),
            pinned_id: "10.1/test`bad".to_owned(),
            channel: SourceChannel::Doi,
            title: "Safe Title".to_owned(),
            authors: vec!["Alice".to_owned()],
            published: "20}x-01-01".to_owned(),
            venue: "Conf".to_owned(),
            peer_reviewed: true,
            primary_category: String::new(),
            abs_url: "https://example.org/a)b\\".to_owned(),
            pdf_url: Some("javascript:alert(1)".to_owned()),
            doi: None,
            code_url: None,
            domain: "sec".to_owned(),
            subdomain: "general".to_owned(),
            sharbh_components: vec!["srx-research".to_owned()],
            target_artifacts: Vec::new(),
            relation: SharbhRelation::Adopt,
            trust_tier: TrustTier::T1,
            adjudication: Adjudication::PeerReviewed,
            liveness: Liveness::Active,
            grade_confidence: GradeConfidence::High,
            confidence_domains: Vec::new(),
            summary: "Summary".to_owned(),
            claims: vec![ClaimCard {
                id: "C1".to_owned(),
                claim: "Claim".to_owned(),
                evidence: "Ev".to_owned(),
                sharbh_implication: "Imp".to_owned(),
                target_artifact: "../escape.md".to_owned(),
            }],
            limitations: String::new(),
            cache_pdf_sha256: None,
            cache_text_sha256: None,
            admitted_on: "2026-01-01".to_owned(),
        };
        let cat = Catalog {
            schema: CATALOG_SCHEMA.to_owned(),
            updated: "2026-01-01".to_owned(),
            domains: vec![DomainSpec {
                slug: "sec".to_owned(),
                title: "Sec```Name".to_owned(),
                specs: vec!["../bad.md".to_owned()],
                adrs: Vec::new(),
                components: vec!["srx-research".to_owned()],
                scope: "Scope".to_owned(),
                axes: Vec::new(),
            }],
            swept: Vec::new(),
            papers: vec![paper],
            rejected: Vec::new(),
        };
        let views = render_all(&cat, "0.1.0");
        let brief = views.files.get("research/sec.md").map(String::as_str);
        assert!(brief.is_some_and(|b| !b.contains("javascript:") && b.contains("](../#)")));
        let bib = views
            .files
            .get("research/references.bib")
            .map(String::as_str);
        assert!(bib.is_some_and(|b| b.contains("year = {2026}") && !b.contains("\\}")));
        assert!(validate_rendered_rel_path("research/foo\\bar.md").is_err());
        assert!(validate_rendered_rel_path("research/foo. ").is_err());
    }
}
