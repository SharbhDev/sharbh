use crate::cli::SiteTarget;
use crate::ingest::DocPage;
use crate::markdown::html_escape;
use crate::routes::{DocPrefix, UrlResolver};
use srx_docgen::features::{CapabilityMaturity, CatalogCapability, FeatureCatalog};
use std::collections::BTreeMap;

/// Generates route-scoped `O(D + M)` pure-CSS rules for `/features/`.
/// Adds 0 bytes to global `site.<sha12>.css` and leaves `nx.<sha12>.css` untouched.
pub fn render_features_css(catalog: &FeatureCatalog) -> String {
    let mut css = String::from(
        ".feat-wrap{display:flex;flex-direction:column;gap:1.25rem;margin-top:1rem}\n\
.feat-legend{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;padding:.75rem 1rem;border:1px solid var(--srx-border);border-radius:6px;background:var(--srx-panel);font-size:.875rem}\n\
.feat-legend>span{display:inline-flex;align-items:center;gap:.35rem}\n\
.feat-filters{display:flex;flex-direction:column;gap:.75rem}\n\
.feat-fs{border:0;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.45rem;align-items:center}\n\
.feat-fs legend{font-size:.75rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--srx-muted);margin-bottom:.35rem;width:100%}\n\
.feat-pill{position:relative;display:inline-flex;align-items:center;gap:.35rem;padding:.35rem .7rem;min-height:2.25rem;border:1px solid var(--srx-border);border-radius:5px;background:var(--srx-panel);color:var(--srx-ink);font-size:.875rem;cursor:pointer;user-select:none}\n\
.feat-pill:hover{border-color:var(--srx-accent)}\n\
.feat-pill:has(input:checked){background:var(--srx-accent);color:var(--srx-accent-ink);border-color:var(--srx-accent)}\n\
.feat-pill:has(input:focus-visible){outline:2px solid var(--srx-focus);outline-offset:2px}\n\
.feat-pill input{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}\n\
.feat-cnt{font-variant-numeric:tabular-nums;opacity:.8;font-size:.8rem}\n\
.feat-dom-drawer{border:1px solid var(--srx-border);border-radius:6px;padding:.65rem .9rem;background:var(--srx-panel)}\n\
.feat-dom-drawer>summary{cursor:pointer;font-size:.8rem;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--srx-muted);list-style:none}\n\
.feat-dom-drawer[open]>summary{margin-bottom:.55rem}\n\
.feat-dom-drawer .feat-fs>legend{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}\n\
.feat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(19rem,1fr));gap:1rem;counter-reset:feat-shown}\n\
.feat-item{display:flex;flex-direction:column;gap:.5rem;padding:1rem;border:1px solid var(--srx-border);border-radius:6px;background:var(--srx-panel);counter-increment:feat-shown}\n\
.feat-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.5rem}\n\
.feat-title{margin:0;font-size:1rem;line-height:1.3;color:var(--srx-ink)}\n\
.feat-dom-tag{font-size:.75rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--srx-muted)}\n\
.feat-summary{margin:0;font-size:.9rem;line-height:1.45;color:var(--srx-prose)}\n\
.feat-meta{display:flex;flex-wrap:wrap;gap:.35rem;font-size:.78rem;color:var(--srx-muted)}\n\
.feat-surf{padding:.12rem .45rem;border:1px solid var(--srx-border);border-radius:4px;background:var(--srx-elevated)}\n\
.feat-badge{display:inline-flex;align-items:center;white-space:nowrap;padding:.18rem .5rem;border-radius:4px;font-size:.72rem;font-weight:600;border:1px solid var(--srx-border);color:var(--srx-ink)}\n\
.feat-badge--built-today{background:var(--srx-ok-soft);border-color:var(--srx-ok);color:var(--srx-ok)}\n\
.feat-badge--v0-1-0{background:var(--srx-info-soft);border-color:var(--srx-info);color:var(--srx-info)}\n\
.feat-badge--staged{background:var(--srx-warn-soft);border-color:var(--srx-warn);color:var(--srx-warn)}\n\
.feat-badge--draft-rfc{background:var(--srx-elevated);border-color:var(--srx-border-strong);color:var(--srx-muted)}\n\
.feat-links{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:auto;padding-top:.45rem;border-top:1px solid var(--srx-border);font-size:.82rem}\n\
.feat-links a{color:var(--srx-link);text-decoration:none;font-weight:500}\n\
.feat-links a:hover{color:var(--srx-link-hover);text-decoration:underline}\n\
.feat-empty{display:none;padding:1.25rem;border:1px dashed var(--srx-border-strong);border-radius:6px;color:var(--srx-muted);text-align:center}\n\
.feat-anchors{display:flex;flex-wrap:wrap;gap:.65rem;margin-top:.5rem;font-size:.82rem}\n\
.feat-spec-list{margin-top:1.5rem;padding-top:1rem;border-top:1px solid var(--srx-border)}\n\
@media (max-width:768px){.feat-pill{min-height:44px;padding:.5rem .8rem}.feat-grid{grid-template-columns:1fr}}\n",
    );

    // Orthogonal O(D + M) exclusion selectors generated directly from catalog enums.
    for m in CapabilityMaturity::ALL {
        let s = m.css_slug();
        css.push_str(&format!(
            ".feat-wrap:has(#fm-{s}:checked) .feat-item:not([data-mat=\"{s}\"]){{display:none}}\n"
        ));
    }
    for d in &catalog.domains {
        let id = &d.id;
        css.push_str(&format!(
            ".feat-wrap:has(#fd-{id}:checked) .feat-item:not([data-dom=\"{id}\"]){{display:none}}\n"
        ));
    }
    // Emit exact build-time selectors for empty (maturity x domain) intersections.
    for m in CapabilityMaturity::ALL {
        let ms = m.css_slug();
        for d in &catalog.domains {
            let has_match = catalog
                .capabilities
                .iter()
                .any(|c| c.maturity == m && c.domain == d.id);
            if !has_match {
                css.push_str(&format!(
                    ".feat-wrap:has(#fm-{ms}:checked):has(#fd-{}:checked) .feat-empty{{display:block}}\n",
                    d.id
                ));
            }
        }
    }
    css
}

fn canonical_parity_href(route: &str) -> &str {
    match route {
        "/docs/features/matrix/" => "/matrix/",
        "/docs/guides/roadmap/" => "/roadmap/",
        other => other,
    }
}

fn parity_label(route: &str) -> &'static str {
    match route {
        "/contain/" => "Containment",
        "/contain/replay/" => "Receipt Replay",
        "/enterprise/" => "Enterprise Security",
        "/editor/" => "Editor",
        "/ide/" => "IDE Parity",
        "/outliner/" => "Outliner",
        "/zed/" => "Zed Parity",
        "/migrate/zed/" => "Zed Migration",
        "/migrate/sublime/" => "Sublime Migration",
        "/migrate/logseq/" => "Logseq Migration",
        "/migrate/t3code/" => "T3 Code Migration",
        "/migrate/opencode/" => "OpenCode Migration",
        "/migrate/roam/" => "Roam Migration",
        "/workflows/" => "Workflows",
        "/t3code/" => "Thread Hub",
        "/antigravity/" => "Browser & Protocols",
        "/models/" => "Models & Providers",
        "/benchmarks/" => "Benchmarks",
        "/roam/" => "Multiplayer Spaces",
        "/surfaces/" => "Six Surfaces",
        "/journeys/" => "Journeys",
        "/config/" => "Settings",
        "/customizations/" => "Plugins & Skills",
        "/showcase/" => "Fidelity Showcase",
        "/brand/" => "Brand & Icons",
        "/fonts/" => "Font Suite",
        "/downloads/" => "Downloads",
        "/matrix/" => "Feature Matrix",
        "/roadmap/" => "Roadmap",
        _ => "Details",
    }
}

fn first_spec_href(
    cap: &CatalogCapability,
    target: SiteTarget,
    p: &DocPrefix,
    resolver: &UrlResolver,
) -> Option<String> {
    let rel = cap
        .specs
        .iter()
        .find(|s| s.starts_with("features/") && s.ends_with(".md"))
        .or_else(|| cap.specs.first())?;
    if let Some(name) = rel
        .strip_prefix("features/")
        .and_then(|s| s.strip_suffix(".md"))
    {
        let route = format!("{}/{name}/", p.features);
        return Some(resolver.href(&route));
    }
    if let Some(name) = rel
        .strip_prefix("specs/")
        .and_then(|s| s.strip_suffix(".md"))
    {
        let route = format!("{}/{name}/", p.specs);
        return Some(resolver.href(&route));
    }
    let _ = target;
    None
}

/// Renders the `0 B JS` `/features/` product catalog page for `Website` and `GhPages`.
pub(crate) fn render_features_page(
    catalog: &FeatureCatalog,
    feature_docs: &[DocPage],
    target: SiteTarget,
    p: &DocPrefix,
    resolver: &UrlResolver,
) -> String {
    let mut dom_titles: BTreeMap<&str, &str> = BTreeMap::new();
    let mut dom_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mat_counts: BTreeMap<CapabilityMaturity, usize> = BTreeMap::new();

    for d in &catalog.domains {
        dom_titles.insert(d.id.as_str(), d.title.as_str());
        dom_counts.insert(d.id.as_str(), 0);
    }
    for m in CapabilityMaturity::ALL {
        mat_counts.insert(m, 0);
    }
    for c in &catalog.capabilities {
        *dom_counts.entry(c.domain.as_str()).or_insert(0) += 1;
        *mat_counts.entry(c.maturity).or_insert(0) += 1;
    }

    let mut ordered: Vec<&CatalogCapability> = catalog.capabilities.iter().collect();
    ordered.sort_by_key(|c| c.maturity);

    let total = catalog.capabilities.len();
    let mut out = String::new();
    out.push_str(
        "<h1>Features</h1>\n\
<p class=\"lead\">Every Sharbh capability in one local-first pure-Rust catalog, separated clearly between source built today and planned release targets. Zero JavaScript runs on this page.</p>\n",
    );
    out.push_str("<div class=\"feat-wrap\">\n");

    // Pre-GA maturity legend.
    out.push_str("<div class=\"feat-legend\" aria-label=\"Maturity legend\">");
    for m in CapabilityMaturity::ALL {
        let count = mat_counts.get(&m).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        out.push_str(&format!(
            "<span><span class=\"feat-badge feat-badge--{}\">{}</span> <span class=\"feat-cnt\">{count}</span></span>",
            m.css_slug(),
            html_escape(m.label())
        ));
    }
    out.push_str("</div>\n");

    // Accessible orthogonal O(D + M) filter bars.
    out.push_str("<div class=\"feat-filters\">\n");
    out.push_str("<fieldset class=\"feat-fs\"><legend>Filter by maturity</legend>\n");
    out.push_str(&format!(
        "<label class=\"feat-pill\"><input type=\"radio\" name=\"fm\" id=\"fm-all\" checked>All <span class=\"feat-cnt\">{total}</span></label>\n"
    ));
    for m in CapabilityMaturity::ALL {
        let count = mat_counts.get(&m).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        let s = m.css_slug();
        out.push_str(&format!(
            "<label class=\"feat-pill\"><input type=\"radio\" name=\"fm\" id=\"fm-{s}\">{} <span class=\"feat-cnt\">{count}</span></label>\n",
            html_escape(m.label())
        ));
    }
    out.push_str("</fieldset>\n");

    out.push_str("<details class=\"feat-dom-drawer\" open><summary>Filter by domain</summary>\n");
    out.push_str("<fieldset class=\"feat-fs\"><legend>Domain</legend>\n");
    out.push_str(&format!(
        "<label class=\"feat-pill\"><input type=\"radio\" name=\"fd\" id=\"fd-all\" checked>All Domains <span class=\"feat-cnt\">{total}</span></label>\n"
    ));
    for d in &catalog.domains {
        let count = dom_counts.get(d.id.as_str()).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        out.push_str(&format!(
            "<label class=\"feat-pill\"><input type=\"radio\" name=\"fd\" id=\"fd-{}\">{} <span class=\"feat-cnt\">{count}</span></label>\n",
            html_escape(&d.id),
            html_escape(&d.title)
        ));
    }
    out.push_str("</fieldset></details>\n</div>\n");

    // Capability cards.
    out.push_str("<div class=\"feat-grid\">\n");
    for c in ordered {
        let dom_title = dom_titles
            .get(c.domain.as_str())
            .copied()
            .unwrap_or(&c.domain);
        let mat_slug = c.maturity.css_slug();
        let mat_label = c.maturity.label();
        out.push_str(&format!(
            "<article class=\"feat-item\" id=\"cap-{}\" data-dom=\"{}\" data-mat=\"{mat_slug}\">\n\
<div class=\"feat-head\"><h2 class=\"feat-title\">{}</h2><span class=\"feat-badge feat-badge--{mat_slug}\">{}</span></div>\n\
<span class=\"feat-dom-tag\">{} &middot; target {}</span>\n\
<p class=\"feat-summary\">{}</p>\n",
            html_escape(&c.id),
            html_escape(&c.domain),
            html_escape(&c.title),
            html_escape(mat_label),
            html_escape(dom_title),
            html_escape(&c.target_release),
            html_escape(&c.summary),
        ));
        if !c.surfaces.is_empty() {
            out.push_str("<div class=\"feat-meta\">");
            for s in &c.surfaces {
                out.push_str(&format!(
                    "<span class=\"feat-surf\">{}</span>",
                    html_escape(s)
                ));
            }
            out.push_str("</div>\n");
        }
        out.push_str("<div class=\"feat-links\">");
        for route in &c.parity_pages {
            if route == "/contain/replay/" && resolver.replay_sri.is_none() {
                continue;
            }
            if target == SiteTarget::GhPages
                && !matches!(route.as_str(), "/matrix/" | "/roadmap/" | "/ide/")
            {
                continue;
            }
            let href = match (target, canonical_parity_href(route)) {
                (SiteTarget::GhPages, "/matrix/") => format!("{}/matrix/", p.features),
                (SiteTarget::GhPages, "/roadmap/") => format!("{}/roadmap/", p.guides),
                (_, other) => other.to_owned(),
            };
            let label = parity_label(canonical_parity_href(route));
            out.push_str(&format!(
                "<a href=\"{}\">{}</a>",
                html_escape(&resolver.href(&href)),
                html_escape(label)
            ));
        }
        if let Some(spec_url) = first_spec_href(c, target, p, resolver) {
            out.push_str(&format!("<a href=\"{}\">Spec</a>", html_escape(&spec_url)));
        }
        out.push_str("</div>\n</article>\n");
    }
    out.push_str("</div>\n");

    // Zero-JS empty state fallback note.
    out.push_str("<p class=\"feat-empty\">No capabilities match both selected filters. Select All to reset.</p>\n");

    // Compact cross-links.
    let (matrix_href, roadmap_href) = match target {
        SiteTarget::Website => ("/matrix/".to_owned(), "/roadmap/".to_owned()),
        SiteTarget::GhPages => (
            format!("{}/matrix/", p.features),
            format!("{}/roadmap/", p.guides),
        ),
    };
    out.push_str(&format!(
        "<div class=\"feat-anchors\"><a class=\"btn btn-secondary\" href=\"{}\">Cross-ADE Matrix</a> <a class=\"btn btn-secondary\" href=\"{}\">Release Roadmap</a></div>\n",
        html_escape(&resolver.href(&matrix_href)),
        html_escape(&resolver.href(&roadmap_href)),
    ));

    if target == SiteTarget::GhPages {
        out.push_str(
            "<section class=\"feat-spec-list\"><h2>Subsystem Specification Index</h2><ul>\n",
        );
        for d in feature_docs {
            out.push_str(&format!(
                "<li><a href=\"{}\">{}</a></li>\n",
                html_escape(&resolver.href(&format!("{}/{}/", p.features, d.slug))),
                html_escape(&d.title)
            ));
        }
        out.push_str("</ul></section>\n");
    }

    out.push_str("</div>\n");
    out
}

/// Renders up to 6 capability pillar rows for the `/` homepage Band 5 table.
pub fn render_home_band5_rows(catalog: &FeatureCatalog, resolver: &UrlResolver) -> String {
    render_home_band5_rows_for_target(catalog, resolver, true)
}

pub fn render_home_band5_rows_for_target(
    catalog: &FeatureCatalog,
    resolver: &UrlResolver,
    use_parity_links: bool,
) -> String {
    let mut pillars: Vec<_> = catalog
        .domains
        .iter()
        .filter_map(|d| d.band5_order.map(|order| (order, d)))
        .collect();
    pillars.sort_by_key(|(order, _)| *order);

    let mut rows = String::new();
    for (_order, d) in pillars {
        let caps: Vec<&CatalogCapability> = catalog
            .capabilities
            .iter()
            .filter(|c| c.domain == d.id)
            .collect();
        let built_count = caps
            .iter()
            .filter(|c| c.maturity == CapabilityMaturity::BuiltToday)
            .count();
        let status_html = if built_count > 0 {
            format!(
                "<span class=\"ed-status ed-status--built\">{} In Source</span>",
                built_count
            )
        } else {
            "<span class=\"ed-status ed-status--target\">Target</span>".to_owned()
        };
        let href = if use_parity_links {
            canonical_parity_href(&d.parity_page)
        } else {
            "/features/"
        };
        rows.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td>{status_html}</td><td>{} capabilities &middot; <a href=\"{}\">Explore</a></td></tr>\n",
            html_escape(&d.title),
            caps.len(),
            html_escape(&resolver.href(href)),
        ));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::render_features_css;
    use srx_docgen::features::{
        CapabilityMaturity, CatalogCapability, CatalogDomain, FeatureCatalog,
    };

    #[test]
    fn features_css_uses_srx_theme_tokens_only() {
        let catalog = FeatureCatalog {
            schema_version: 1,
            domains: vec![CatalogDomain {
                id: "verification".to_owned(),
                title: "Verification".to_owned(),
                summary: "Proofs and gates.".to_owned(),
                parity_page: "/benchmarks/".to_owned(),
                band5_order: Some(1),
                line: 1,
            }],
            capabilities: vec![CatalogCapability {
                id: "sample".to_owned(),
                domain: "verification".to_owned(),
                title: "Sample".to_owned(),
                summary: "Sample capability.".to_owned(),
                maturity: CapabilityMaturity::BuiltToday,
                target_release: "v0.1.0".to_owned(),
                surfaces: vec!["cli".to_owned()],
                parity_pages: vec!["/benchmarks/".to_owned()],
                adrs: vec![],
                design_docs: vec![],
                specs: vec![],
                freeze_ids: vec![],
                crates: vec![],
                evidence: vec![],
                line: 1,
            }],
            non_product_design_docs: vec![],
            non_product_adrs: vec![],
        };
        let css = render_features_css(&catalog);
        for required in [
            ".feat-wrap",
            ".feat-empty",
            ".feat-dom-drawer .feat-fs>legend",
            "--srx-border",
            "--srx-panel",
            "--srx-accent-ink",
            ".feat-wrap:has(#fm-built-today:checked)",
            ".feat-wrap:has(#fd-verification:checked)",
        ] {
            assert!(css.contains(required), "missing {required} in features.css");
        }
        for forbidden in [
            "var(--border)",
            "var(--surface)",
            "var(--fg)",
            "var(--muted)",
            "var(--accent)",
        ] {
            assert!(
                !css.contains(forbidden),
                "unexpected undefined token {forbidden} in features.css"
            );
        }
    }
}
