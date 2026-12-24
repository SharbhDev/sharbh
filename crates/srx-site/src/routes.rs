use crate::cli::{BuildMode, SiteTarget};
use crate::diagrams::{
    render_ipc_topology_svg, render_subtrack_heatmap_svg, render_verdict_bar_svg,
};
use crate::error::SiteError;
use crate::ingest::{
    DocPage, SUBTRACK_DEFS, SiteData, ToolRow, extract_gtm_summary, strip_front_matter,
};
use crate::learn::{
    PERSONA_TRACKS, render_drill, render_games_arcade, render_home_micro_playground,
    render_learn_hub, render_persona_track, render_play_hub,
};
use crate::markdown::{
    TocItem, brand_asset_dimensions, html_escape, render_markdown_doc_with_assets,
    sanitize_external_url,
};
use crate::theme::{ArcadeIntegrity, IslandAssets, THEME_FAMILIES, icon};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const GH_PAGES_CSP: &str = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'";
const WEBSITE_HEADERS_BASE: &str = "/*\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/assets/*\n  Cache-Control: public, max-age=300, must-revalidate\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n  Access-Control-Allow-Origin: *\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/build-manifest.json\n  Cache-Control: no-cache, must-revalidate\n";
const WEBSITE_HEADERS_ARCADE: &str = "/*\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/cedar/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/undo/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/tokens/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/lattice/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/swarm/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/learn/play/voice/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n\n/assets/*\n  Cache-Control: public, max-age=300, must-revalidate\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n  Access-Control-Allow-Origin: *\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/build-manifest.json\n  Cache-Control: no-cache, must-revalidate\n";
const WEBSITE_REDIRECTS: &str = "/audit/* /tools/:splat 301\n/download /downloads/ 301\n/games /learn/play/ 301\n/games/* /learn/play/:splat 301\n/docs/features/matrix/ /matrix/ 301\n/docs/features/matrix /matrix/ 301\n/docs/guides/roadmap/ /roadmap/ 301\n/docs/guides/roadmap /roadmap/ 301\n/rscode /ide/ 301\n/rscode/ /ide/ 301\n";

const WEBSITE_HEADERS_REPLAY_BLOCK: &str = "\n/contain/replay/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; connect-src 'none'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";
const WEBSITE_HEADERS_ISLAND_BLOCK: &str = "\n/learn/studio/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";

fn render_website_headers(allow_arcade: bool, allow_replay: bool, allow_island: bool) -> String {
    let mut out = if allow_arcade {
        WEBSITE_HEADERS_ARCADE.to_owned()
    } else {
        WEBSITE_HEADERS_BASE.to_owned()
    };
    if allow_replay {
        out.push_str(WEBSITE_HEADERS_REPLAY_BLOCK);
    }
    if allow_island {
        out.push_str(WEBSITE_HEADERS_ISLAND_BLOCK);
    }
    out
}

#[derive(Debug, Clone)]
pub struct UrlResolver {
    pub origin: String,
    pub base_path: String,
    pub asset_versions: BTreeMap<String, String>,
    pub arcade_integrity: Option<ArcadeIntegrity>,
    pub replay_sri: Option<String>,
    pub island_assets: Option<IslandAssets>,
}

impl UrlResolver {
    pub fn new(origin: &str, base_path: &str) -> Self {
        let clean_origin = origin.trim_end_matches('/').to_owned();
        let trimmed = base_path.trim().trim_matches('/');
        let clean_base = if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{trimmed}")
        };
        Self {
            origin: clean_origin,
            base_path: clean_base,
            asset_versions: BTreeMap::new(),
            arcade_integrity: None,
            replay_sri: None,
            island_assets: None,
        }
    }

    pub fn with_asset_versions(mut self, versions: BTreeMap<String, String>) -> Self {
        self.asset_versions = versions;
        self
    }

    pub fn with_arcade_integrity(mut self, integrity: Option<ArcadeIntegrity>) -> Self {
        self.arcade_integrity = integrity;
        self
    }

    pub fn with_replay_sri(mut self, sri: Option<String>) -> Self {
        self.replay_sri = sri;
        self
    }

    pub fn with_island_assets(mut self, assets: Option<IslandAssets>) -> Self {
        self.island_assets = assets;
        self
    }

    pub fn href(&self, route: &str) -> String {
        if route.starts_with("http://") || route.starts_with("https://") {
            return route.to_owned();
        }
        let path = if route.starts_with('/') {
            route.to_owned()
        } else {
            format!("/{route}")
        };
        if self.base_path.is_empty() {
            path
        } else {
            format!("{}{}", self.base_path, path)
        }
    }

    pub fn canonical(&self, route: &str) -> String {
        format!("{}{}", self.origin, self.href(route))
    }

    pub fn asset(&self, rel: &str) -> String {
        let clean = rel.trim_start_matches('/');
        let base = self.href(&format!("/assets/{clean}"));
        match self.asset_versions.get(clean) {
            Some(ver) => format!("{base}?v={ver}"),
            None => base,
        }
    }
}

#[derive(Debug, Clone)]
struct DocPrefix {
    guides: &'static str,
    principles: &'static str,
    specs: &'static str,
    adr: &'static str,
    features: &'static str,
    research: &'static str,
}

fn doc_prefix_for(target: SiteTarget) -> DocPrefix {
    match target {
        SiteTarget::Website => DocPrefix {
            guides: "/docs/guides",
            principles: "/docs/principles",
            specs: "/docs/specs",
            adr: "/docs/adr",
            features: "/docs/features",
            research: "/docs/research",
        },
        SiteTarget::GhPages => DocPrefix {
            guides: "/guides",
            principles: "/principles",
            specs: "/specs",
            adr: "/adr",
            features: "/features",
            research: "/research",
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DossierLinkMode {
    GitHub,
    LocalAudit,
    LocalTools,
}

fn build_doc_route_map(
    data: &SiteData,
    target: SiteTarget,
    mode: BuildMode,
    p: &DocPrefix,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for d in &data.principles_docs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.principles, d.slug));
    }
    for d in &data.specs_docs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.specs, d.slug));
    }
    for d in &data.adr_docs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.adr, d.slug));
    }
    for d in &data.feature_docs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.features, d.slug));
    }
    for d in &data.research_briefs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.research, d.slug));
    }
    for d in &data.guide_docs {
        map.insert(d.rel_path.clone(), format!("{}/{}/", p.guides, d.slug));
    }
    map.insert(
        "principles/README.md".to_owned(),
        format!("{}/", p.principles),
    );
    map.insert("specs/README.md".to_owned(), format!("{}/", p.specs));
    map.insert("adr/README.md".to_owned(), format!("{}/", p.adr));
    map.insert("features/README.md".to_owned(), format!("{}/", p.features));
    map.insert("research/README.md".to_owned(), format!("{}/", p.research));
    if target == SiteTarget::Website {
        map.insert("features/matrix.md".to_owned(), "/matrix/".to_owned());
        map.insert("design/roadmap.md".to_owned(), "/roadmap/".to_owned());
        map.insert("pitch/README.md".to_owned(), "/investors/".to_owned());
        for (slug, doc) in &data.learn_handbooks {
            map.insert(doc.rel_path.clone(), format!("/learn/{slug}/"));
        }
    }
    if target == SiteTarget::Website && mode == BuildMode::Full {
        for tool in &data.tools {
            map.insert(tool.dossier_path.clone(), format!("/tools/{}/", tool.slug));
        }
    }
    if target == SiteTarget::GhPages && mode == BuildMode::Full {
        for tool in &data.tools {
            map.insert(tool.dossier_path.clone(), format!("/audit/{}/", tool.slug));
        }
    }
    map
}

pub fn emit_site(
    data: &SiteData,
    target: SiteTarget,
    mode: BuildMode,
    resolver: &UrlResolver,
    git_sha: &str,
    out_dir: &Path,
) -> Result<usize, SiteError> {
    let mut pages: BTreeMap<String, String> = BTreeMap::new();
    let mut static_files: BTreeMap<String, String> = BTreeMap::new();

    match target {
        SiteTarget::GhPages => {
            static_files.insert(".nojekyll".to_owned(), String::new());
            build_gh_pages(data, mode, resolver, git_sha, &mut pages, &mut static_files)?;
        }
        SiteTarget::Website => {
            let headers = render_website_headers(
                resolver.arcade_integrity.is_some(),
                resolver.replay_sri.is_some(),
                resolver.island_assets.is_some(),
            );
            static_files.insert("_headers".to_owned(), headers);
            static_files.insert("_redirects".to_owned(), WEBSITE_REDIRECTS.to_owned());
            build_website(data, mode, resolver, git_sha, &mut pages, &mut static_files)?;
        }
    }

    for route in pages.keys() {
        if route == "/r" || route == "/r/" || route.starts_with("/r/") {
            return Err(SiteError::SecurityViolation(format!(
                "Route '{route}' is reserved for app.sharbh.dev and banned on {}.",
                target.as_str()
            )));
        }
    }

    let mut sitemap_urls: Vec<String> = Vec::new();
    for (route, html) in &pages {
        if route == "/404.html" {
            fs::write(out_dir.join("404.html"), html)?;
            continue;
        }
        let rel_dir = route.trim_matches('/');
        let dir = if rel_dir.is_empty() {
            out_dir.to_path_buf()
        } else {
            out_dir.join(rel_dir)
        };
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("index.html"), html)?;
        sitemap_urls.push(resolver.canonical(route));
    }

    sitemap_urls.sort();
    let mut sitemap = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for u in &sitemap_urls {
        sitemap.push_str(&format!("  <url><loc>{}</loc></url>\n", html_escape(u)));
    }
    sitemap.push_str("</urlset>\n");
    static_files.insert("sitemap.xml".to_owned(), sitemap);
    static_files.insert(
        "robots.txt".to_owned(),
        format!(
            "User-agent: *\nAllow: /\nSitemap: {}\n",
            resolver.canonical("/sitemap.xml")
        ),
    );

    for (rel, content) in &static_files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, content)?;
    }

    Ok(pages.len())
}

fn theme_color_meta(data: &SiteData) -> String {
    let tokens = data.facts.tokens.as_ref().and_then(|r| r.as_ref().ok());
    let dark = tokens
        .and_then(|bt| bt.themes.get("sharbh-dark"))
        .and_then(|t| t.chrome.get("bg_canvas"))
        .map(|c| c.rgb.to_hex())
        .unwrap_or_else(|| "#0D1117".to_owned());
    let light = tokens
        .and_then(|bt| bt.themes.get("sharbh-light"))
        .and_then(|t| t.chrome.get("bg_canvas"))
        .map(|c| c.rgb.to_hex())
        .unwrap_or_else(|| "#FFFFFF".to_owned());
    format!(
        "<meta name=\"color-scheme\" content=\"dark light\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"{}\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"{}\">\n",
        html_escape(&dark),
        html_escape(&light),
    )
}

struct ShellCtx<'a> {
    target: SiteTarget,
    resolver: &'a UrlResolver,
    data: &'a SiteData,
    git_sha: &'a str,
}

#[derive(Default)]
struct ShellMeta<'a> {
    og_title: Option<&'a str>,
    og_description: Option<&'a str>,
    og_image: Option<&'a str>,
}

fn page_shell_compact(
    ctx: &ShellCtx<'_>,
    route: &str,
    title: &str,
    description: &str,
    body_html: &str,
) -> String {
    page_shell_compact_with_meta(
        ctx,
        route,
        title,
        description,
        body_html,
        ShellMeta::default(),
    )
}

fn page_shell_compact_with_meta(
    ctx: &ShellCtx<'_>,
    route: &str,
    title: &str,
    description: &str,
    body_html: &str,
    meta: ShellMeta<'_>,
) -> String {
    let ShellCtx {
        target,
        resolver,
        data,
        git_sha,
    } = *ctx;
    let nav_items: &[(&str, &str)] = match target {
        SiteTarget::Website => &[
            ("/docs/", "Docs"),
            ("/tools/", "Tools"),
            ("/matrix/", "Matrix"),
            ("/learn/", "Learn"),
            ("/brand/", "Brand"),
            ("/investors/", "Investors"),
        ],
        SiteTarget::GhPages => &[
            ("/docs/", "Docs"),
            ("/specs/", "Specs"),
            ("/adr/", "ADRs"),
            ("/features/", "Features"),
            ("/research/", "Research"),
            ("/audit/", "Audit"),
        ],
    };
    let mut nav_links = String::new();
    let mut mobile_links = String::new();
    for (path, label) in nav_items {
        let current = if route == *path || (path != &"/" && route.starts_with(path)) {
            " aria-current=\"page\""
        } else {
            ""
        };
        let url = html_escape(&resolver.href(path));
        nav_links.push_str(&format!("<a href=\"{url}\"{current}>{label}</a>"));
        mobile_links.push_str(&format!("<a href=\"{url}\"{current}>{label}</a>"));
    }
    if target == SiteTarget::Website {
        nav_links.push_str(
            "<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>",
        );
        mobile_links.push_str(
            "<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>\
<a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh Hub</a>\
<a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh App</a>",
        );
    } else {
        nav_links.push_str(
            "<a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a>",
        );
        mobile_links.push_str(
            "<a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a>",
        );
    }
    mobile_links.push_str(
        "<a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI)</a>\
<a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (.sn)</a>",
    );
    mobile_links.push_str(
        "<a href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\">GitHub Source</a>",
    );
    let page_title = format!("{title} — Sharbh");
    let short_sha: String = git_sha.chars().take(7).collect();
    let canonical = resolver.canonical(route);
    let body_cls = match target {
        SiteTarget::Website => "surface-flagship",
        SiteTarget::GhPages => "surface-telemetry",
    };
    let csp_meta = if target == SiteTarget::GhPages {
        format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{GH_PAGES_CSP}\">\n")
    } else {
        String::new()
    };
    let index_href = match target {
        SiteTarget::Website => ("/tools/", "Tool Explorer"),
        SiteTarget::GhPages => ("/audit/", "Audit Index"),
    };
    let theme_radios = "<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-light\">\
<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-auto\" checked>\
<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-obsidian\">\
<input class=\"theme-radio\" type=\"checkbox\" id=\"cvd-safe\">\n\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-auto\" checked>\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f0\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f1\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f2\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f3\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f4\">\n";
    let mobile_nav = format!(
        "<nav id=\"mobile-nav\" class=\"mobile-nav\" popover=\"auto\" aria-label=\"Mobile\">\
<div class=\"pop-head\"><strong>Navigation</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Esc</button></div>\
<div class=\"mobile-nav-list\">{mobile_links}</div>\
<div class=\"mobile-mode-row\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\">{}<span>Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\">{}<span>Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-obsidian\">{}<span>Dark</span></label>\
</div>\
<label class=\"cvd-toggle mobile-cvd-btn\" for=\"cvd-safe\">{}<span>Colorblind-safe (CVD)</span></label>\
</nav>\n",
        icon("sun"),
        icon("sun-moon"),
        icon("moon"),
        icon("eye"),
    );
    let theme_meta = theme_color_meta(data);
    let og_image_url = html_escape(&format!(
        "{}{}",
        resolver.origin,
        resolver.asset(meta.og_image.unwrap_or("brand/social-banner.jpg"))
    ));
    let og_alt = html_escape(meta.og_title.unwrap_or(&page_title));
    let rss_href = html_escape(&resolver.href("/rss.xml"));
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
{theme_meta}<title>{}</title>\n\
<meta name=\"description\" content=\"{}\">\n\
<link rel=\"canonical\" href=\"{}\">\n\
{csp_meta}\
<meta property=\"og:site_name\" content=\"Sharbh\">\n\
<meta property=\"og:title\" content=\"{}\">\n\
<meta property=\"og:description\" content=\"{}\">\n\
<meta property=\"og:url\" content=\"{}\">\n\
<meta property=\"og:type\" content=\"article\">\n\
<meta property=\"og:image\" content=\"{og_image_url}\">\n\
<meta property=\"og:image:width\" content=\"1200\">\n\
<meta property=\"og:image:height\" content=\"630\">\n\
<meta property=\"og:image:alt\" content=\"{og_alt}\">\n\
<meta name=\"twitter:card\" content=\"summary_large_image\">\n\
<meta name=\"twitter:image\" content=\"{og_image_url}\">\n\
<link rel=\"alternate\" type=\"application/rss+xml\" title=\"Sharbh Changelog\" href=\"{rss_href}\">\n\
<link rel=\"icon\" type=\"image/svg+xml\" href=\"{}\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
</head>\n<body class=\"{body_cls}\">\n\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
{theme_radios}\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand-link\" href=\"{}\"><img src=\"{}\" alt=\"\" width=\"26\" height=\"26\"><span>SHARBH</span></a>\
<nav class=\"nav-primary\" aria-label=\"Primary\">{nav_links}</nav>\
<div class=\"nav-actions\">\
<button type=\"button\" class=\"morph-trigger\" popovertarget=\"morph-popover\" aria-label=\"Morph fidelity level\"><span class=\"morph-trigger-dot\" aria-hidden=\"true\"></span><span>FX</span><span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></button>\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\" title=\"Light mode (page preview)\">{}<span class=\"sr-only\">Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\" title=\"Follow OS color mode\">{}<span class=\"sr-only\">Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-obsidian\" title=\"Dark mode (page preview)\">{}<span class=\"sr-only\">Dark</span></label>\
</div>\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette (page preview)\">{}<span>CVD</span></label>\
<a class=\"nav-icon-btn\" href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\" aria-label=\"GitHub Repository\">{}</a>\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" aria-label=\"Open menu\">Menu</button>\
</div></div></header>\n\
{mobile_nav}\
<div id=\"morph-popover\" class=\"morph-popover\" popover=\"auto\" aria-label=\"Morph fidelity level\">\
<div class=\"pop-head\"><strong>Morph Fidelity</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"morph-popover\" popovertargetaction=\"hide\">Esc</button></div>\
<div class=\"morph-slider\" role=\"radiogroup\" aria-label=\"Morph fidelity level\">\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\
<label class=\"morph-opt\" for=\"morph-auto\" title=\"Auto adaptive fidelity\">Auto</label>\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"F0 Terminal\">F0</label>\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"F1 Embedded\">F1</label>\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"F2 Flat\">F2</label>\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"F3 Balanced\">F3</label>\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"F4 Full\">F4</label>\
</div>\
<p class=\"morph-caption\">\
<span class=\"morph-cap morph-cap--auto\">Auto follows system motion, contrast, and display capabilities.</span>\
<span class=\"morph-cap morph-cap--f0\">F0 Terminal switches to monospace wireframe with 0 px corners, dashed borders, and zero motion.</span>\
<span class=\"morph-cap morph-cap--f1\">F1 Embedded keeps static flat panels for low-power devices.</span>\
<span class=\"morph-cap morph-cap--f2\">F2 Flat disables shadows and glass blur for sharp contrast.</span>\
<span class=\"morph-cap morph-cap--f3\">F3 Balanced keeps subtle depth with static borders.</span>\
<span class=\"morph-cap morph-cap--f4\">F4 Full unlocks frosted glass cards, specular highlights, radiant auras, and fast orbital glow.</span>\
</p>\
<a class=\"morph-pop-link\" href=\"{}\">Open Interactive Showcase &rarr;</a>\
</div>\n\
<main id=\"content\"><div class=\"container\">\n{body_html}\n</div></main>\n\
<footer class=\"site-footer\"><div class=\"footer-bottom\"><div class=\"footer-inner\">\
<span><strong>SHARBH</strong> v{} &middot; <code>{}</code> &middot; Apache-2.0 License</span>\
<span class=\"nowrap\"><a href=\"{}\">{}</a> &middot; <a href=\"{}\">Docs</a> &middot; <a href=\"https://sharbh.dev/\">sharbh.dev</a> &middot; <a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri</a> &middot; <a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni</a> &middot; <a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Hub</a> &middot; <a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a> &middot; <a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">App</a></span>\
</div></div></footer>\n</body>\n</html>\n",
        html_escape(&page_title),
        html_escape(description),
        html_escape(&canonical),
        html_escape(meta.og_title.unwrap_or(&page_title)),
        html_escape(meta.og_description.unwrap_or(description)),
        html_escape(&canonical),
        html_escape(&resolver.asset("brand/mark.svg")),
        html_escape(&resolver.asset("site.css")),
        html_escape(&resolver.href("/")),
        html_escape(&resolver.asset("brand/mark.svg")),
        icon("sun"),
        icon("sun-moon"),
        icon("moon"),
        icon("eye"),
        icon("github"),
        html_escape(&resolver.href("/showcase/")),
        html_escape(&data.facts.version),
        html_escape(&short_sha),
        html_escape(&resolver.href(index_href.0)),
        index_href.1,
        html_escape(&resolver.href("/docs/")),
    )
}

fn page_shell(
    ctx: &ShellCtx<'_>,
    route: &str,
    title: &str,
    description: &str,
    body_html: &str,
) -> String {
    page_shell_with_meta(
        ctx,
        route,
        title,
        description,
        body_html,
        ShellMeta::default(),
    )
}

fn page_shell_with_meta(
    ctx: &ShellCtx<'_>,
    route: &str,
    title: &str,
    description: &str,
    body_html: &str,
    meta: ShellMeta<'_>,
) -> String {
    let ShellCtx {
        target,
        resolver,
        data,
        git_sha,
    } = *ctx;
    let p = doc_prefix_for(target);
    let body_cls = match target {
        SiteTarget::Website => "surface-flagship",
        SiteTarget::GhPages => "surface-telemetry",
    };
    let nav_items: &[(&str, &str)] = match target {
        SiteTarget::Website => &[
            ("/docs/", "Docs"),
            ("/tools/", "Tools"),
            ("/matrix/", "Matrix"),
            ("/learn/", "Learn"),
            ("/brand/", "Brand"),
            ("/investors/", "Investors"),
        ],
        SiteTarget::GhPages => &[
            ("/docs/", "Docs"),
            ("/specs/", "Specs"),
            ("/adr/", "ADRs"),
            ("/features/", "Features"),
            ("/research/", "Research"),
            ("/audit/", "Audit"),
        ],
    };
    let pill_text = if data.release_manifest.is_some() {
        format!("v{}", data.facts.version)
    } else if data.workspace_crate_count > 0 {
        format!(
            "v{} · {} Crates",
            data.facts.version, data.workspace_crate_count
        )
    } else {
        format!("v{} · Pre-GA", data.facts.version)
    };
    let pill_class = if data.release_manifest.is_some() {
        "status-pill status-pill--ok nav-pill-hide"
    } else {
        "status-pill status-pill--warn nav-pill-hide"
    };

    let mut nav_links = String::new();
    let mut mobile_links = String::new();
    for (path, label) in nav_items {
        let current = if route == *path || (path != &"/" && route.starts_with(path)) {
            " aria-current=\"page\""
        } else {
            ""
        };
        let url = html_escape(&resolver.href(path));
        nav_links.push_str(&format!("<a href=\"{url}\"{current}>{label}</a>"));
        mobile_links.push_str(&format!("<a href=\"{url}\"{current}>{label}</a>"));
    }
    if target == SiteTarget::Website {
        nav_links.push_str(
            "<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>",
        );
        mobile_links.push_str(
            "<a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Market</a>\
<a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh Hub</a>\
<a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh App</a>",
        );
    } else {
        nav_links.push_str(
            "<a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a>",
        );
        mobile_links.push_str(
            "<a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a>",
        );
    }
    mobile_links.push_str(
        "<a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI)</a>\
<a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (.sn)</a>",
    );
    mobile_links.push_str(
        "<a href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\">GitHub Source</a>",
    );

    let csp_meta = if target == SiteTarget::GhPages {
        format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{GH_PAGES_CSP}\">\n")
    } else {
        String::new()
    };
    let studio_css_link = if route == "/brand/" {
        format!(
            "<link rel=\"stylesheet\" href=\"{}\">\n",
            html_escape(&resolver.asset("studio.css"))
        )
    } else {
        String::new()
    };
    let pitch_css_link = if target == SiteTarget::Website && route == "/investors/" {
        format!(
            "<link rel=\"stylesheet\" href=\"{}\">\n",
            html_escape(&resolver.asset("pitch.css"))
        )
    } else {
        String::new()
    };
    let arcade_game_id = match route {
        "/learn/play/cedar/" => Some(1u32),
        "/learn/play/undo/" => Some(2u32),
        "/learn/play/tokens/" => Some(3u32),
        "/learn/play/lattice/" => Some(4u32),
        "/learn/play/swarm/" => Some(5u32),
        "/learn/play/voice/" => Some(6u32),
        _ => None,
    };
    let (arcade_css_link, arcade_script_tag) = if target == SiteTarget::Website
        && let Some(game_id) = arcade_game_id
        && let Some(sri) = resolver.arcade_integrity.as_ref()
    {
        (
            format!(
                "<link rel=\"stylesheet\" href=\"{}\">\n",
                html_escape(&resolver.asset("arcade.css"))
            ),
            format!(
                "<script type=\"module\" src=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\" data-game-id=\"{game_id}\" data-wasm-url=\"{}\" data-wasm-integrity=\"{}\"></script>\n",
                html_escape(&resolver.asset("arcade/boot.js")),
                html_escape(&sri.boot_js_sri),
                html_escape(&resolver.asset("arcade/srx_arcade.wasm")),
                html_escape(&sri.wasm_sri),
            ),
        )
    } else {
        (String::new(), String::new())
    };
    let island_script_tag = if target == SiteTarget::Website
        && route == "/learn/studio/"
        && let Some(isl) = resolver.island_assets.as_ref()
    {
        format!(
            "<script type=\"module\" src=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\" data-island=\"studio\" data-wasm-url=\"{}\" data-wasm-integrity=\"{}\"></script>\n",
            html_escape(&resolver.asset(&isl.boot_rel)),
            html_escape(&isl.boot_sri),
            html_escape(&resolver.asset(&isl.wasm_rel)),
            html_escape(&isl.wasm_sri),
        )
    } else {
        String::new()
    };
    let footer_mode_note = if target == SiteTarget::Website
        && arcade_game_id.is_some()
        && resolver.arcade_integrity.is_some()
    {
        "WebGL2 WASM &middot; SHA-256 SRI"
    } else if target == SiteTarget::Website
        && route == "/learn/studio/"
        && resolver.island_assets.is_some()
    {
        "Rust-WASM &middot; 0 Hz Idle &middot; SHA-256 SRI"
    } else {
        "0 B JS &middot; 0 B WASM"
    };
    let page_title = if title == "Sharbh" {
        let fallback = "Run agents locally. Keep secrets contained.";
        let h = ctx
            .data
            .facts
            .narrative
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|n| n.positioning.headline.as_str())
            .unwrap_or(fallback);
        format!("Sharbh: {h}")
    } else {
        format!("{title} — Sharbh")
    };
    let short_sha: String = git_sha.chars().take(7).collect();
    let canonical = resolver.canonical(route);

    let theme_radios = "<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-light\">\
<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-auto\" checked>\
<input class=\"theme-radio\" type=\"radio\" name=\"srx-theme\" id=\"theme-obsidian\">\
<input class=\"theme-radio\" type=\"checkbox\" id=\"cvd-safe\">\n\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-auto\" checked>\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f0\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f1\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f2\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f3\">\
<input class=\"morph-radio\" type=\"radio\" name=\"srx-morph\" id=\"morph-f4\">\n";

    let footer_tools = match target {
        SiteTarget::Website => resolver.href("/tools/"),
        SiteTarget::GhPages => resolver.href("/audit/"),
    };
    let footer_matrix = match target {
        SiteTarget::Website => resolver.href("/matrix/"),
        SiteTarget::GhPages => resolver.href(&format!("{}/matrix/", p.features)),
    };
    let footer_roadmap = match target {
        SiteTarget::Website => resolver.href("/roadmap/"),
        SiteTarget::GhPages => resolver.href(&format!("{}/roadmap/", p.guides)),
    };
    let footer_learn = match target {
        SiteTarget::Website => resolver.href("/learn/"),
        SiteTarget::GhPages => resolver.href("/games/"),
    };
    let footer_contain = html_escape(&resolver.href("/contain/"));
    let footer_showcase = html_escape(&resolver.href("/showcase/"));
    let footer_replay_li = if target == SiteTarget::Website && resolver.replay_sri.is_some() {
        format!(
            "<li><a href=\"{}\">Offline Receipt Verifier</a></li>",
            html_escape(&resolver.href("/contain/replay/"))
        )
    } else {
        String::new()
    };
    let footer_brand = match target {
        SiteTarget::Website => resolver.href("/brand/"),
        SiteTarget::GhPages => resolver.href(&format!("{}/design-system/", p.guides)),
    };
    let footer_downloads = match target {
        SiteTarget::Website => resolver.href("/downloads/"),
        SiteTarget::GhPages => "https://github.com/SharbhDev/sharbh/releases".to_owned(),
    };
    let footer_benchmarks_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Benchmarks</a></li>\n<li><a href=\"{}\">Zed &amp; Delta Parity</a></li>",
            html_escape(&resolver.href("/benchmarks/")),
            html_escape(&resolver.href("/zed/")),
        ),
        SiteTarget::GhPages => String::new(),
    };
    let footer_labs_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Sharbh Labs (Act-2)</a></li>",
            html_escape(&resolver.href("/labs/"))
        ),
        SiteTarget::GhPages => String::new(),
    };
    let footer_investors_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Investors</a></li>",
            html_escape(&resolver.href("/investors/"))
        ),
        SiteTarget::GhPages => {
            "<li><a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li>"
                .to_owned()
        }
    };
    let footer_html = format!(
        "<footer class=\"site-footer\">\
<div class=\"footer-cols\">\
<div class=\"footer-col\"><h4>Platform</h4><ul>\
<li><a href=\"{}\">Overview</a></li>\
<li><a href=\"{}\">Docs Hub</a></li>\
<li><a href=\"{footer_tools}\">Tool Explorer</a></li>\
<li><a href=\"{footer_matrix}\">Cross-ADE Matrix</a></li>\
</ul></div>\
<div class=\"footer-col\"><h4>Specifications</h4><ul>\
<li><a href=\"{}\">Crate Specs</a></li>\
<li><a href=\"{}\">Accepted ADRs</a></li>\
<li><a href=\"{}\">Feature Specs</a></li>\
<li><a href=\"{}\">Research Briefs</a></li>\
<li><a href=\"{}\">AGENTS.md</a></li>\
</ul></div>\
<div class=\"footer-col\"><h4>Explore</h4><ul>\
<li><a href=\"{footer_contain}\">Attack vs. Contain</a></li>\
{footer_replay_li}\
<li><a href=\"{footer_showcase}\">Morph Showcase</a></li>\
<li><a href=\"{footer_learn}\">Learn &amp; Drills</a></li>\
<li><a href=\"{footer_roadmap}\">Release Roadmap</a></li>\
{footer_benchmarks_li}\
<li><a href=\"{footer_brand}\">Brand &amp; Tokens</a></li>\
<li><a href=\"{footer_downloads}\">Downloads</a></li>\
</ul></div>\
<div class=\"footer-col\"><h4>Sharbh Trinity</h4><ul>\
{footer_labs_li}\
{footer_investors_li}\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI)</a></li>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (.sn)</a></li>\
<li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh Hub</a></li>\
<li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh Marketplace</a></li>\
<li><a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh App</a></li>\
<li><a href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\">GitHub Source</a></li>\
<li><a href=\"{}\">llms.txt</a></li>\
<li><a href=\"{}\">RSS Changelog</a></li>\
<li><a href=\"{}\">build-manifest.json</a></li>\
</ul></div>\
</div>\
<div class=\"footer-bottom\"><div class=\"footer-inner\">\
<span><strong>SHARBH</strong> &middot; Apache-2.0 License &middot; NOTICE &middot; ASD-STE100 Issue 9</span>\
<span class=\"nowrap\">{footer_mode_note} &middot; Commit <code>{}</code></span>\
</div></div></footer>\n",
        html_escape(&resolver.href("/")),
        html_escape(&resolver.href("/docs/")),
        html_escape(&resolver.href(&format!("{}/", p.specs))),
        html_escape(&resolver.href(&format!("{}/", p.adr))),
        html_escape(&resolver.href(&format!("{}/", p.features))),
        html_escape(&resolver.href(&format!("{}/", p.research))),
        html_escape(&resolver.href(&format!("{}/agents/", p.guides))),
        html_escape(&resolver.href("/llms.txt")),
        html_escape(&resolver.href("/rss.xml")),
        html_escape(&resolver.href("/build-manifest.json")),
        html_escape(&short_sha),
    );

    let mobile_nav = format!(
        "<nav id=\"mobile-nav\" class=\"mobile-nav\" popover=\"auto\" aria-label=\"Mobile\">\
<div class=\"pop-head\"><strong>Navigation</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Esc</button></div>\
<div class=\"mobile-nav-list\">{mobile_links}</div>\
<div class=\"mobile-mode-row\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\">{}<span>Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\">{}<span>Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-obsidian\">{}<span>Dark</span></label>\
</div>\
<label class=\"cvd-toggle mobile-cvd-btn\" for=\"cvd-safe\">{}<span>Colorblind-safe (CVD)</span></label>\
</nav>\n",
        icon("sun"),
        icon("sun-moon"),
        icon("moon"),
        icon("eye"),
    );

    let theme_meta = theme_color_meta(data);
    let og_image_url = html_escape(&format!(
        "{}{}",
        resolver.origin,
        resolver.asset(meta.og_image.unwrap_or("brand/social-banner.jpg"))
    ));
    let og_alt = html_escape(meta.og_title.unwrap_or(&page_title));
    let rss_href = html_escape(&resolver.href("/rss.xml"));
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
{theme_meta}{csp_meta}<title>{}</title>\n\
<meta name=\"description\" content=\"{}\">\n\
<link rel=\"canonical\" href=\"{}\">\n\
<meta property=\"og:site_name\" content=\"Sharbh\">\n\
<meta property=\"og:title\" content=\"{}\">\n\
<meta property=\"og:description\" content=\"{}\">\n\
<meta property=\"og:url\" content=\"{}\">\n\
<meta property=\"og:type\" content=\"website\">\n\
<meta property=\"og:image\" content=\"{og_image_url}\">\n\
<meta property=\"og:image:width\" content=\"1200\">\n\
<meta property=\"og:image:height\" content=\"630\">\n\
<meta property=\"og:image:alt\" content=\"{og_alt}\">\n\
<meta name=\"twitter:card\" content=\"summary_large_image\">\n\
<meta name=\"twitter:image\" content=\"{og_image_url}\">\n\
<link rel=\"alternate\" type=\"application/rss+xml\" title=\"Sharbh Changelog\" href=\"{rss_href}\">\n\
<link rel=\"icon\" type=\"image/svg+xml\" href=\"{}\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
{studio_css_link}{pitch_css_link}{arcade_css_link}</head>\n\
<body class=\"{body_cls}\">\n\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
{theme_radios}\
<div class=\"page-backdrop\" aria-hidden=\"true\"></div>\n\
<header class=\"site-header\"><div class=\"header-inner\">\n\
<a class=\"brand-link\" href=\"{}\"><img src=\"{}\" alt=\"\" width=\"30\" height=\"30\"><span>SHARBH</span><span class=\"{pill_class}\">{}</span></a>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">{nav_links}</nav>\n\
<div class=\"nav-actions\">\n\
<button type=\"button\" class=\"morph-trigger\" popovertarget=\"morph-popover\" aria-label=\"Morph fidelity level\"><span class=\"morph-trigger-dot\" aria-hidden=\"true\"></span><span>FX</span><span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></button>\n\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\" title=\"Light mode (page preview)\">{}<span class=\"sr-only\">Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\" title=\"Follow OS color mode\">{}<span class=\"sr-only\">Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-obsidian\" title=\"Dark mode (page preview)\">{}<span class=\"sr-only\">Dark</span></label>\
</div>\n\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette (page preview)\">{}<span>CVD</span></label>\n\
<a class=\"nav-icon-btn\" href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\" aria-label=\"GitHub Repository\">{}</a>\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" aria-label=\"Open menu\">Menu</button>\n\
</div></div><div class=\"read-progress\" aria-hidden=\"true\"></div></header>\n\
{mobile_nav}\
<div id=\"morph-popover\" class=\"morph-popover\" popover=\"auto\" aria-label=\"Morph fidelity level\">\n\
<div class=\"pop-head\"><strong>Morph Fidelity</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"morph-popover\" popovertargetaction=\"hide\">Esc</button></div>\n\
<div class=\"morph-slider\" role=\"radiogroup\" aria-label=\"Morph fidelity level\">\n\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\n\
<label class=\"morph-opt\" for=\"morph-auto\" title=\"Auto adaptive fidelity\">Auto</label>\n\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"F0 Terminal\">F0</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"F1 Embedded\">F1</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"F2 Flat\">F2</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"F3 Balanced\">F3</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"F4 Full\">F4</label>\n\
</div>\n\
<p class=\"morph-caption\">\n\
<span class=\"morph-cap morph-cap--auto\">Auto follows system motion, contrast, and display capabilities.</span>\n\
<span class=\"morph-cap morph-cap--f0\">F0 Terminal switches to monospace wireframe with 0 px corners, dashed borders, and zero motion.</span>\n\
<span class=\"morph-cap morph-cap--f1\">F1 Embedded keeps static flat panels for low-power devices.</span>\n\
<span class=\"morph-cap morph-cap--f2\">F2 Flat disables shadows and glass blur for sharp contrast.</span>\n\
<span class=\"morph-cap morph-cap--f3\">F3 Balanced keeps subtle depth with static borders.</span>\n\
<span class=\"morph-cap morph-cap--f4\">F4 Full unlocks frosted glass cards, specular highlights, radiant auras, and fast orbital glow.</span>\n\
</p>\n\
<a class=\"morph-pop-link\" href=\"{}\">Open Interactive Showcase &rarr;</a>\n\
</div>\n\
<main id=\"content\"><div class=\"container\">\n\
{body_html}\n\
</div></main>\n\
{footer_html}\
{arcade_script_tag}{island_script_tag}</body>\n\
</html>\n",
        html_escape(&page_title),
        html_escape(description),
        html_escape(&canonical),
        html_escape(meta.og_title.unwrap_or(&page_title)),
        html_escape(meta.og_description.unwrap_or(description)),
        html_escape(&canonical),
        html_escape(&resolver.asset("brand/mark.svg")),
        html_escape(&resolver.asset("site.css")),
        html_escape(&resolver.href("/")),
        html_escape(&resolver.asset("brand/mark.svg")),
        html_escape(&pill_text),
        icon("sun"),
        icon("sun-moon"),
        icon("moon"),
        icon("eye"),
        icon("github"),
        html_escape(&resolver.href("/showcase/")),
    )
}

fn themed_svg_pair(resolver: &UrlResolver, stem: &str, alt: &str, w: u32, h: u32) -> String {
    format!(
        "<img class=\"svg-dark\" src=\"{}\" alt=\"{}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\">\
<img class=\"svg-light\" src=\"{}\" alt=\"{}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\">",
        resolver.asset(&format!("brand/{stem}-dark.svg")),
        html_escape(alt),
        resolver.asset(&format!("brand/{stem}-light.svg")),
        html_escape(alt),
    )
}

fn render_hero_contain_panel(resolver: &UrlResolver, scenario_count: usize) -> String {
    let contain_href = html_escape(&resolver.href("/contain/"));
    let replay_btn = if resolver.replay_sri.is_some() {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Offline Receipt Verifier</a>",
            html_escape(&resolver.href("/contain/replay/"))
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"contain-split\">\
<div class=\"contain-lane contain-lane--unprotected\">\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--danger\">Normal AI Agent</span> &middot; Unblocked</div>\
<ul class=\"contain-audit-list\">\
<li><strong>.env Leak:</strong> secret key sent to an unpinned external host</li>\
<li><strong>Poisoned MCP:</strong> tainted PR comment calls an external tool</li>\
<li><strong>Plan Escape:</strong> source file modified while in read-only mode</li>\
</ul>\
</div>\
<div class=\"contain-lane contain-lane--sharbh\">\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--ok\">Inside Sharbh</span> &middot; Cedar Forbid</div>\
<ul class=\"contain-audit-list\">\
<li><code>inv-3a-unpinned-secret-inject</code> &middot; blocked before egress</li>\
<li><code>inv-3-tainted-egress-and-tools</code> &middot; blocked before MCP call</li>\
<li><code>inv-9-plan-explore-readonly</code> &middot; blocked before write</li>\
</ul>\
<p class=\"muted\"><code>0 / 32 B</code> canary leaked &middot; <code>/undo</code> rewinds <code>cp_1 -&gt; cp_0</code> while audit stays append-only.</p>\
</div>\
</div>\
<div class=\"term-controls\"><span>{scenario_count} build-time Cedar scenarios &middot; 0 B JS</span><span class=\"btn-row\"><a class=\"btn btn-sm btn-primary\" href=\"{contain_href}\">Open All {scenario_count} Scenarios</a>{replay_btn}</span></div>"
    )
}

fn render_workspace_verify_panel() -> &'static str {
    "<div class=\"term-cinema\">\
<span class=\"tc-line\"><span class=\"syn-fn\">$ cargo</span> xtask docs check &amp;&amp; <span class=\"syn-fn\">cargo</span> test -p srx-policy</span>\
<span class=\"tc-line tc-dim\"># Verbatim invariant from crates/srx-policy/policies/baseline.cedar</span>\
<span class=\"tc-line tc-info\">@id(&quot;inv-2-dark-factory-tier3&quot;)</span>\
<span class=\"tc-line tc-warn\">forbid (principal, action, resource) when {</span>\
<span class=\"tc-line tc-warn\">  context.axes.autonomyMode == &quot;DarkFactory&quot; &amp;&amp;</span>\
<span class=\"tc-line tc-warn\">  context.axes.sandboxTier == &quot;Tier3WorktreeOnly&quot; &amp;&amp;</span>\
<span class=\"tc-line tc-warn\">  !context.hasVerifiedTier3Override };</span>\
<span class=\"tc-line tc-ok\">[VERIFIED] Static excerpt from main — clone and run locally.</span>\
</div>\
<div class=\"term-controls\"><span>srx &middot; main &middot; 3 worktrees &middot; fail-closed</span><span class=\"btn-row\"><button type=\"button\" class=\"btn btn-sm\" popovertarget=\"pop-cedar-proof\">Inspect Policy Proof</button><a href=\"https://github.com/SharbhDev/sharbh/blob/main/crates/srx-policy/policies/baseline.cedar\" rel=\"noopener noreferrer\">baseline.cedar</a></span></div>\
<div id=\"pop-cedar-proof\" class=\"proof-popover\" popover>\
<div class=\"pop-head\"><strong>How Cedar Blocks Agent Mistakes</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"pop-cedar-proof\" popovertargetaction=\"hide\">Esc</button></div>\
<p>Every shell command, file write, and network call passes through a default-deny policy gate before spawn. A single <code>forbid</code> rule overrides all <code>permit</code> rules, so autonomous runs cannot escalate outside their isolated worktree.</p>\
</div>"
}

fn render_policy_studio_page(resolver: &UrlResolver) -> String {
    let live_badge = if resolver.island_assets.is_some() {
        "<span class=\"nx-badge nx-badge--ok\">Live Rust-WASM</span>"
    } else {
        "<span class=\"nx-badge nx-badge--info\">Static Fallback</span>"
    };
    let status_text = if resolver.island_assets.is_some() {
        "Ready · loading SRI-pinned Rust-WASM policy engine · 0 Hz idle"
    } else {
        "Static fallback active (build with --island-dir to activate live Rust-WASM)"
    };
    format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Learn</a> / Policy Studio</p>\n\
<div class=\"eyebrow\">{} AIRLOCKED RUST-WASM STUDIO &middot; 0 HZ IDLE</div>\n\
<h1>Cedar Policy &amp; Containment Studio</h1>\n\
<p class=\"lead\">Evaluate Sharbh baseline containment invariants inside a pure-Rust WebAssembly island. Controls run only on input events with zero animation loops and zero outbound network calls.</p>\n\
<div class=\"nx-island-stage\">\n\
<div class=\"nx-island-stage-head\">\
<span class=\"nx-island-stage-title\">Baseline Invariant Evaluator</span>\
<div class=\"nx-badges\">{live_badge}<span class=\"nx-badge nx-badge--accent\">SHA-256 SRI</span><span class=\"nx-badge\">worker-src 'none'</span></div>\
</div>\n\
<div class=\"srx-studio-grid\">\n\
<label class=\"srx-studio-field\" for=\"srx-preset\"><span>Scenario Preset</span>\
<select class=\"srx-studio-select\" id=\"srx-preset\">\
<option value=\"0\">inv-2: DarkFactory in Tier3WorktreeOnly</option>\
<option value=\"1\">inv-3b: Tainted ExecCommand</option>\
<option value=\"2\">inv-1: Agent ForcePush</option>\
<option value=\"3\">inv-5a: AirgapLocal EgressHttp</option>\
<option value=\"4\">inv-4: Voice-only ConfirmDestructive</option>\
<option value=\"5\">Clean Supervised WriteFile (ALLOW)</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-principal\"><span>Principal</span>\
<select class=\"srx-studio-select\" id=\"srx-principal\">\
<option value=\"0\">Agent</option>\
<option value=\"1\">Worker</option>\
<option value=\"2\">Plugin</option>\
<option value=\"3\">Peer</option>\
<option value=\"4\">TvKioskPeer</option>\
<option value=\"5\">HumanUser</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-action\"><span>Action</span>\
<select class=\"srx-studio-select\" id=\"srx-action\">\
<option value=\"0\">ExecCommand</option>\
<option value=\"1\">WriteFile</option>\
<option value=\"2\">ForcePush</option>\
<option value=\"3\">EgressHttp</option>\
<option value=\"4\">InjectSecret</option>\
<option value=\"5\">InstallPlugin</option>\
<option value=\"6\">MutatePlan</option>\
<option value=\"7\">DispatchPlanTask</option>\
<option value=\"8\">ConfirmDestructive</option>\
<option value=\"9\">ReadWallboard</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-autonomy\"><span>Autonomy Mode</span>\
<select class=\"srx-studio-select\" id=\"srx-autonomy\">\
<option value=\"0\">Supervised</option>\
<option value=\"1\" selected>DarkFactory</option>\
<option value=\"2\">PlanReadOnly</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-tier\"><span>Sandbox Tier</span>\
<select class=\"srx-studio-select\" id=\"srx-tier\">\
<option value=\"0\">Tier1MicroVm</option>\
<option value=\"1\">Tier2OsSandbox</option>\
<option value=\"2\" selected>Tier3WorktreeOnly</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-egress\"><span>Egress Tier</span>\
<select class=\"srx-studio-select\" id=\"srx-egress\">\
<option value=\"0\">AirgapLocal</option>\
<option value=\"1\" selected>LanVpnMesh</option>\
<option value=\"2\">InternetRelay</option>\
</select></label>\n\
</div>\n\
<div class=\"srx-studio-checks\" role=\"group\" aria-label=\"Policy context flags\">\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-tainted\"><span>Tainted input</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-protected\"><span>Protected path</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-voice\"><span>Voice confirmed</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-approved\"><span>Human approved</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-biometric\"><span>Biometric proof</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-pinned\"><span>Pinned allowlist</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-declass\"><span>Declassified receipt</span></label>\n\
</div>\n\
<div class=\"nx-studio-actions\"><button type=\"button\" class=\"btn nx-studio-btn\" id=\"studio-copy\">Copy Permalink</button><button type=\"button\" class=\"btn nx-studio-btn\" id=\"studio-reset\">Reset Defaults</button></div>\n\
<p class=\"nx-studio-banner\" id=\"studio-status\" data-state=\"danger\" role=\"status\" aria-live=\"polite\">{status_text}</p>\n\
{flow_svg}\
<pre class=\"srx-studio-out\" id=\"studio-out\" tabindex=\"0\"><code>{{\n  &quot;decision&quot;: &quot;DENY&quot;,\n  &quot;principal&quot;: &quot;Agent&quot;,\n  &quot;action&quot;: &quot;ExecCommand&quot;,\n  &quot;axes&quot;: {{\n    &quot;autonomyMode&quot;: &quot;DarkFactory&quot;,\n    &quot;sandboxTier&quot;: &quot;Tier3WorktreeOnly&quot;,\n    &quot;egressTier&quot;: &quot;LanVpnMesh&quot;\n  }},\n  &quot;forbid_rules&quot;: [&quot;inv-2-dark-factory-tier3&quot;],\n  &quot;advice&quot;: [],\n  &quot;explanations&quot;: [{{\n    &quot;rule&quot;: &quot;inv-2-dark-factory-tier3&quot;,\n    &quot;reason&quot;: &quot;DarkFactory cannot run in Tier3WorktreeOnly without verified override.&quot;\n  }}]\n}}</code></pre>\n\
</div>\n\
<p class=\"btn-row\">\
<a class=\"btn\" href=\"{}\">Open Attack vs. Contain</a>\
<a class=\"btn\" href=\"{}\">Launch 6 Arcade Labs</a>\
<a class=\"btn\" href=\"{}\">Read Sandbox Spec</a>\
</p>\n",
        html_escape(&resolver.href("/")),
        html_escape(&resolver.href("/learn/")),
        icon("shield"),
        html_escape(&resolver.href("/contain/")),
        html_escape(&resolver.href("/learn/play/")),
        html_escape(&resolver.href("/docs/specs/sandbox/")),
        flow_svg = crate::nx::render_flow(&crate::nx::NxFlow {
            id: "srx-flow",
            aria_label: "Cedar policy evaluation pipeline",
            nodes: &[
                crate::nx::NxFlowNode {
                    id: "srx-f1",
                    eyebrow: "01 Request",
                    title: "Principal & Action",
                    sub: "Agent / ExecCommand",
                    tone: crate::nx::NxTone::Info,
                },
                crate::nx::NxFlowNode {
                    id: "srx-f2",
                    eyebrow: "02 Posture",
                    title: "3-Axis Context",
                    sub: "DarkFactory / Tier3",
                    tone: crate::nx::NxTone::Danger,
                },
                crate::nx::NxFlowNode {
                    id: "srx-f3",
                    eyebrow: "03 Cedar Gate",
                    title: "Baseline Invariant",
                    sub: "inv-2-dark-factory-tier3",
                    tone: crate::nx::NxTone::Danger,
                },
                crate::nx::NxFlowNode {
                    id: "srx-f4",
                    eyebrow: "04 Decision",
                    title: "Verdict",
                    sub: "DENY",
                    tone: crate::nx::NxTone::Danger,
                },
            ],
        }),
    )
}

fn render_sharbh_nx_sections(target: SiteTarget, resolver: &UrlResolver) -> String {
    use crate::nx::{
        NxAccordionItem, NxBadge, NxCompare, NxCompareRow, NxGauge, NxIslandCta, NxStep, NxStepper,
        NxTone, render_accordion, render_compare, render_gauges, render_island_cta, render_stepper,
    };

    let stepper = render_stepper(&NxStepper {
        id: "srx-lifecycle",
        aria_label: "Sharbh agent request lifecycle",
        steps: &[
            NxStep {
                label: "Intent",
                eyebrow: "Step 01 · Input Normalization",
                title: "Capture Typed Agent Intent",
                body: "Every prompt, file edit, and shell request enters srxd as a typed record scoped to the active worktree.",
                code: Some("srx wrap -- cargo test"),
                badges: &[
                    NxBadge {
                        label: "Typed RPC",
                        tone: NxTone::Info,
                    },
                    NxBadge {
                        label: "Worktree Scoped",
                        tone: NxTone::Accent,
                    },
                ],
            },
            NxStep {
                label: "Cedar Gate",
                eyebrow: "Step 02 · Policy Kernel",
                title: "Evaluate Fail-Closed Cedar Rules",
                body: "A single forbid rule overrides every permit rule before any process starts or credential proxy opens.",
                code: Some(
                    "forbid (principal, action, resource) when { context.axes.sandboxTier == \"Tier3WorktreeOnly\" && !context.hasVerifiedTier3Override };",
                ),
                badges: &[
                    NxBadge {
                        label: "Default Deny",
                        tone: NxTone::Ok,
                    },
                    NxBadge {
                        label: "cedar-policy v4",
                        tone: NxTone::Info,
                    },
                ],
            },
            NxStep {
                label: "OS Sandbox",
                eyebrow: "Step 03 · Host Containment",
                title: "Run Inside OS Isolation Boundaries",
                body: "Commands execute inside Linux Landlock and seccomp or macOS Seatbelt so host keys and parent directories stay unreachable.",
                code: Some("srx-sandbox: apply Landlock FS allowlist + Seatbelt deny-default"),
                badges: &[
                    NxBadge {
                        label: "Landlock + Seatbelt",
                        tone: NxTone::Ok,
                    },
                    NxBadge {
                        label: "No Host Keys",
                        tone: NxTone::Warn,
                    },
                ],
            },
            NxStep {
                label: "Atomic /undo",
                eyebrow: "Step 04 · Shadow Rollback",
                title: "Revert Files Without History Loss",
                body: "Shadow-Git checkpoints restore workspace files cleanly while preserving immutable audit receipts.",
                code: Some(
                    "srx demo --json   # offline 4-layer proof; TUI: /stage-revert -> /commit-revert",
                ),
                badges: &[
                    NxBadge {
                        label: "Two-Phase Revert",
                        tone: NxTone::Ok,
                    },
                    NxBadge {
                        label: "Audit Intact",
                        tone: NxTone::Accent,
                    },
                ],
            },
        ],
    });

    let compare = render_compare(&NxCompare {
        id: "srx-compare",
        baseline_name: "Electron ADE",
        native_name: "Sharbh Target",
        rows: &[
            NxCompareRow {
                metric: "Desktop Idle Memory (Target vs. Measured)",
                baseline_label: "741-2,397 MiB",
                baseline_pct: 95,
                native_label: "<= 180 MiB",
                native_pct: 20,
                delta: "Target <= 24%",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Policy Enforcement Before Spawn",
                baseline_label: "Prompt rules",
                baseline_pct: 80,
                native_label: "Cedar default-deny",
                native_pct: 100,
                delta: "Fail-Closed",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Credential Storage Posture",
                baseline_label: "Plaintext env / DB",
                baseline_pct: 85,
                native_label: "OS Keyring proxy",
                native_pct: 15,
                delta: "Zero Plaintext",
                tone: NxTone::Info,
            },
            NxCompareRow {
                metric: "Documentation Portal Runtime",
                baseline_label: "Client JS bundle",
                baseline_pct: 75,
                native_label: "0 B JS / WASM",
                native_pct: 5,
                delta: "Measured 0 B",
                tone: NxTone::Ok,
            },
        ],
        evidence_summary: Some("Methodology: Measured facts vs. pre-binary Targets"),
        evidence_body: Some(
            "Electron idle memory reflects published baseline measurements (741-2,397 MiB). Sharbh daemon (<50 MiB) and desktop (<=180 MiB) figures are pre-binary v0.1.0 CI exit targets. Homepage 0 B JS/WASM is measured on every site build.",
        ),
    });

    let gauges = render_gauges(&[
        NxGauge {
            value: "100%",
            label: "Fail-Closed Cedar Gate",
            status: "Built Today",
            pct: 100,
            tone: NxTone::Ok,
            aria_label: "100 percent fail-closed Cedar policy gate",
        },
        NxGauge {
            value: "<=24%",
            label: "Electron Idle RSS Target",
            status: "v0.1.0 Target",
            pct: 24,
            tone: NxTone::Info,
            aria_label: "Target desktop memory at or below 24 percent of Electron baseline",
        },
        NxGauge {
            value: "0 B",
            label: "Homepage JS and WASM",
            status: "Measured",
            pct: 100,
            tone: NxTone::Accent,
            aria_label: "Zero bytes of JavaScript and WebAssembly on the homepage",
        },
    ]);

    let faq = render_accordion(
        "srx-faq",
        &[
            NxAccordionItem {
                question: "How does Sharbh block unsafe agent commands?",
                answer: "Every shell command, file write, and network call passes through a default-deny Cedar policy check before the OS sandbox starts the process.",
                open: true,
            },
            NxAccordionItem {
                question: "Does /undo rewrite Git history?",
                answer: "No. Two-phase rollback restores files from shadow-Git checkpoints and leaves your commits and audit receipts untouched.",
                open: false,
            },
            NxAccordionItem {
                question: "Why does sharbh.dev ship 0 B JavaScript on core pages?",
                answer: "Pure HTML5 and CSS keep pages fast, inspectable, and immune to script injection while interactive arcade labs opt into SRI-pinned airlocks.",
                open: false,
            },
            NxAccordionItem {
                question: "Can Sharbh run offline with local models?",
                answer: "Yes. The 42-provider offline catalog includes Ollama, llama.cpp, MLX, LM Studio, and vLLM with zero required cloud accounts.",
                open: false,
            },
        ],
    );

    let (primary_href, primary_label, secondary_href, secondary_label) = match target {
        SiteTarget::Website if resolver.island_assets.is_some() => (
            resolver.href("/learn/studio/"),
            "Launch Live Policy Studio",
            resolver.href("/contain/"),
            "Open Attack vs. Contain",
        ),
        SiteTarget::Website => (
            resolver.href("/contain/"),
            "Open Attack vs. Contain",
            resolver.href("/learn/play/"),
            "Launch 6 Arcade Labs",
        ),
        SiteTarget::GhPages => (
            resolver.href("/games/"),
            "Open Interactive Games",
            resolver.href("/docs/"),
            "Browse Docs Hub",
        ),
    };
    let island_body = match (
        target,
        resolver.island_assets.is_some(),
        resolver.replay_sri.is_some(),
    ) {
        (SiteTarget::Website, true, true) => {
            "Core docs ship 0 B JavaScript and 0 B WebAssembly. Opt-in /learn/studio/ uses SHA-256 SRI with script-src 'self' 'wasm-unsafe-eval' and connect-src 'self'; /contain/replay/ runs offline with connect-src 'none'."
        }
        (SiteTarget::Website, true, false) => {
            "Core docs ship 0 B JavaScript and 0 B WebAssembly. Opt-in /learn/studio/ uses SHA-256 SRI with script-src 'self' 'wasm-unsafe-eval' and connect-src 'self'."
        }
        (SiteTarget::Website, false, true) => {
            "Core docs ship 0 B JavaScript and 0 B WebAssembly. Opt-in /contain/replay/ verifies receipts offline with SHA-256 SRI and connect-src 'none'."
        }
        _ => {
            "This build ships 0 B JavaScript and 0 B WebAssembly. Core walkthroughs and containment drills run with zero client scripts."
        }
    };
    let island = render_island_cta(&NxIslandCta {
        eyebrow: "Sandboxed Interactive Labs",
        title: "Test Containment Rules Inside Scoped Browser Sandboxes",
        body: island_body,
        primary_href: &primary_href,
        primary_label,
        secondary_href: Some(&secondary_href),
        secondary_label: Some(secondary_label),
        badges: &[
            NxBadge {
                label: "SHA-256 SRI",
                tone: NxTone::Ok,
            },
            NxBadge {
                label: "0 Hz Idle",
                tone: NxTone::Info,
            },
            NxBadge {
                label: "Scoped CSP",
                tone: NxTone::Accent,
            },
        ],
    });

    format!(
        "<section class=\"reveal-card nx-section\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">STANDARDIZED REQUEST LIFECYCLE</div><h2>Trace One Agent Action From Intent to /undo</h2><p class=\"muted\">Shared Trinity zero-JavaScript lifecycle stepper across sharbh.dev, prangri.dev, and shulni.dev.</p></div></div>\n\
{stepper}\n</section>\n\
<section class=\"reveal-card nx-section\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">HEAD-TO-HEAD COMPARISON</div><h2>Uncontained Baseline vs. Sharbh Containment</h2><p class=\"muted\">Toggle Split, Baseline, or Sharbh Target to compare memory, policy, and runtime posture.</p></div></div>\n\
{compare}\n{gauges}\n</section>\n\
<section class=\"reveal-card nx-section\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">PLAIN-ENGLISH FAQ</div><h2>Key Containment Questions</h2></div></div>\n\
{faq}\n{island}\n</section>\n"
    )
}

fn render_hero_diff_triage_panel() -> &'static str {
    "<div class=\"diff-triage\">\
<input class=\"diff-fold-input\" type=\"checkbox\" id=\"hero-diff-fold\" checked>\
<div class=\"diff-triage-bar\"><span>3 files &middot; 1 high-risk &middot; 1 boilerplate</span><label class=\"diff-fold-btn\" for=\"hero-diff-fold\">Auto-Fold Boilerplate</label></div>\
<div class=\"diff-card diff-card--high\">\
<div class=\"diff-card-head\"><span>crates/srx-policy/src/eval.rs</span><span class=\"diff-risk diff-risk--high\">HIGH RISK</span></div>\
<div class=\"diff-card-body\"><div class=\"diff-card-inner\"><pre><code><span class=\"syn-del\">- if ctx.allow_override { return Decision::Allow; }</span>\n<span class=\"syn-add\">+ if has_forbid(decision) { return Decision::Deny; }</span></code></pre></div></div>\
</div>\
<div class=\"diff-card\">\
<div class=\"diff-card-head\"><span>crates/srx-tui/src/diff.rs</span><span class=\"diff-risk diff-risk--std\">STANDARD</span></div>\
<div class=\"diff-card-body\"><div class=\"diff-card-inner\"><pre><code><span class=\"syn-add\">+ sections.sort_by_key(|s| s.risk.rank());</span></code></pre></div></div>\
</div>\
<div class=\"diff-card diff-card--boiler\">\
<div class=\"diff-card-head\"><span>Cargo.lock</span><span class=\"diff-risk diff-risk--fold\">AUTO-FOLD</span></div>\
<div class=\"diff-fold-note\">Collapsed &middot; Toggle Auto-Fold Boilerplate to inspect 184 lockfile lines.</div>\
<div class=\"diff-card-body\"><div class=\"diff-card-inner\"><pre><code><span class=\"syn-dim\">@@ -412,6 +412,6 @@</span>\n<span class=\"syn-del\">- checksum = &quot;8f3a...1c02&quot;</span>\n<span class=\"syn-add\">+ checksum = &quot;9b2e...7d44&quot;</span></code></pre></div></div>\
</div>\
</div>"
}

fn doc_route(target: SiteTarget, base: &str, doc: &DocPage) -> String {
    if target == SiteTarget::Website {
        if doc.rel_path == "features/matrix.md" {
            return "/matrix/".to_owned();
        }
        if doc.rel_path == "design/roadmap.md" {
            return "/roadmap/".to_owned();
        }
    }
    format!("{base}/{}/", doc.slug)
}

fn render_doc_sidebar(
    target: SiteTarget,
    data: &SiteData,
    p: &DocPrefix,
    resolver: &UrlResolver,
    active_route: &str,
) -> String {
    let mut s = String::from("<aside class=\"doc-sidebar\" aria-label=\"Documentation\">\n");
    let groups: &[(&str, &str, &[DocPage])] = &[
        ("Core Guides", p.guides, &data.guide_docs),
        ("Core Principles", p.principles, &data.principles_docs),
        ("Crate Specs", p.specs, &data.specs_docs),
        ("ADRs", p.adr, &data.adr_docs),
        ("Features", p.features, &data.feature_docs),
        ("Research", p.research, &data.research_briefs),
    ];
    for (heading, base, docs) in groups {
        if docs.is_empty() {
            continue;
        }
        let open_attr = if active_route.starts_with(&format!("{base}/")) {
            " open"
        } else {
            ""
        };
        s.push_str(&format!(
            "<details class=\"nav-group\"{open_attr}><summary><span>{heading}</span><span>{}</span></summary>\n<ul class=\"doc-nav-list\">\n",
            docs.len()
        ));
        for d in *docs {
            let route = doc_route(target, base, d);
            let current = if route == active_route {
                " aria-current=\"page\""
            } else {
                ""
            };
            s.push_str(&format!(
                "<li><a href=\"{}\"{current}>{}</a></li>\n",
                resolver.href(&route),
                html_escape(&d.title)
            ));
        }
        s.push_str("</ul></details>\n");
    }
    s.push_str("</aside>\n");
    s
}

#[allow(clippy::too_many_arguments)]
fn emit_doc_section(
    ctx: &ShellCtx<'_>,
    data: &SiteData,
    p: &DocPrefix,
    route_map: &BTreeMap<String, String>,
    group_label: &str,
    section_base: &str,
    docs: &[DocPage],
    pages: &mut BTreeMap<String, String>,
) {
    let resolver = ctx.resolver;
    for (idx, doc) in docs.iter().enumerate() {
        if ctx.target == SiteTarget::Website
            && (doc.rel_path == "features/matrix.md" || doc.rel_path == "design/roadmap.md")
        {
            continue;
        }
        let route = format!("{section_base}/{}/", doc.slug);
        let rendered = render_markdown_doc_with_assets(
            &doc.body_md,
            &resolver.base_path,
            Some(&doc.source_dir),
            route_map,
            &resolver.asset_versions,
        );
        let sidebar = render_doc_sidebar(ctx.target, data, p, resolver, &route);
        let mut toc_html = String::new();
        if !rendered.toc.is_empty() {
            toc_html.push_str(
                "<aside class=\"doc-toc\" aria-label=\"On this page\">\n\
<div class=\"sidebar-group-title\">On This Page</div>\n<ul>\n",
            );
            for item in &rendered.toc {
                let cls = if item.level == 3 {
                    " class=\"toc-h3\""
                } else {
                    ""
                };
                toc_html.push_str(&format!(
                    "<li><a{cls} href=\"#{}\">{}</a></li>\n",
                    html_escape(&item.slug),
                    html_escape(&item.text)
                ));
            }
            toc_html.push_str("</ul>\n</aside>\n");
        }
        let mut pager =
            String::from("<nav class=\"doc-pager\" aria-label=\"Document pagination\">");
        if idx > 0 {
            let prev = &docs[idx - 1];
            pager.push_str(&format!(
                "<a href=\"{}\"><span class=\"doc-pager-dir\">Previous</span><strong>{}</strong></a>",
                resolver.href(&doc_route(ctx.target, section_base, prev)),
                html_escape(&prev.title)
            ));
        } else {
            pager.push_str("<span></span>");
        }
        if idx + 1 < docs.len() {
            let next = &docs[idx + 1];
            pager.push_str(&format!(
                "<a class=\"doc-pager-next\" href=\"{}\"><span class=\"doc-pager-dir\">Next</span><strong>{}</strong></a>",
                resolver.href(&doc_route(ctx.target, section_base, next)),
                html_escape(&next.title)
            ));
        } else {
            pager.push_str("<span></span>");
        }
        pager.push_str("</nav>\n");
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Docs</a> / <a href=\"{}\">{group_label}</a> / {}</p>\n\
<div class=\"doc-layout\">\n{sidebar}\
<article class=\"doc-article\">\n\
<div class=\"doc-meta-bar\">\
<span class=\"status-pill status-pill--accent\">{group_label}</span>\
<span>{} min read</span>\
<span>Source: <a href=\"https://github.com/SharbhDev/sharbh/blob/main/{}\"><code>{}</code></a></span>\
</div>\n{}\n{pager}</article>\n{toc_html}</div>\n",
            resolver.href("/"),
            resolver.href("/docs/"),
            resolver.href(&format!("{section_base}/")),
            html_escape(&doc.title),
            rendered.read_minutes,
            html_escape(&doc.rel_path),
            html_escape(&doc.rel_path),
            rendered.html
        );
        pages.insert(
            route.clone(),
            page_shell(ctx, &route, &doc.title, &doc.summary, &body),
        );
    }
}

fn render_docs_hub(
    target: SiteTarget,
    data: &SiteData,
    p: &DocPrefix,
    resolver: &UrlResolver,
) -> String {
    let total_docs = data.guide_docs.len()
        + data.principles_docs.len()
        + data.specs_docs.len()
        + data.adr_docs.len()
        + data.feature_docs.len()
        + data.research_briefs.len();
    let search_route = match target {
        SiteTarget::Website => "/docs/search/",
        SiteTarget::GhPages => "/search/",
    };
    let mut s = format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / Docs</p>\n\
<div class=\"eyebrow\">{} FULL IN-SITE DOCUMENTATION &middot; {total_docs} RENDERED PAGES</div>\n\
<h1>Sharbh Documentation Hub</h1>\n\
<p class=\"lead\">Filter by role lens below. Every guide, core principle, crate spec, ADR, feature spec, and research brief renders in-site with syntax highlighting, compiled Mermaid SVGs, and TOC sidebars.</p>\n\
<div class=\"btn-row docs-search-cta\"><a class=\"btn btn-primary\" href=\"{}\">{} Search All Corpora</a></div>\n\
<input class=\"filter-input\" type=\"radio\" name=\"rl\" id=\"rl-all\" checked>\
<input class=\"filter-input\" type=\"radio\" name=\"rl\" id=\"rl-intern\">\
<input class=\"filter-input\" type=\"radio\" name=\"rl\" id=\"rl-dev\">\
<input class=\"filter-input\" type=\"radio\" name=\"rl\" id=\"rl-arch\">\
<input class=\"filter-input\" type=\"radio\" name=\"rl\" id=\"rl-pm\">\
<div class=\"filter-bar\">\
<label class=\"filter-pill\" for=\"rl-all\">All ({total_docs})</label>\
<label class=\"filter-pill\" for=\"rl-intern\">Intern</label>\
<label class=\"filter-pill\" for=\"rl-dev\">Developer</label>\
<label class=\"filter-pill\" for=\"rl-arch\">Architect</label>\
<label class=\"filter-pill\" for=\"rl-pm\">Product Manager</label>\
</div>\n<div class=\"grid grid-3 docs-lens-grid spotlight-grid\">\n",
        resolver.href("/"),
        icon("book-open"),
        resolver.href(search_route),
        icon("search")
    );
    let sections: &[(&str, &str, &str, &[DocPage])] = &[
        ("Guide", p.guides, "intern dev arch pm", &data.guide_docs),
        (
            "Principle",
            p.principles,
            "arch dev intern pm",
            &data.principles_docs,
        ),
        ("Spec", p.specs, "dev arch", &data.specs_docs),
        ("ADR", p.adr, "arch dev", &data.adr_docs),
        ("Feature", p.features, "dev pm intern", &data.feature_docs),
        ("Research", p.research, "arch pm", &data.research_briefs),
    ];
    for (badge, base, roles, docs) in sections {
        for d in *docs {
            let eyebrow = if *badge == "Guide" {
                guide_eyebrow(d.slug.as_str()).unwrap_or(badge)
            } else {
                badge
            };
            s.push_str(&format!(
                "<a class=\"card-link\" data-roles=\"{roles}\" href=\"{}\"><div><div class=\"eyebrow\">{eyebrow}</div><h3>{}</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">Read Doc {}</span></a>\n",
                resolver.href(&doc_route(target, base, d)),
                html_escape(&d.title),
                html_escape(&d.summary),
                icon("arrow-right")
            ));
        }
    }
    s.push_str("</div>\n");
    if target == SiteTarget::Website {
        s.push_str(&format!(
            "<section class=\"card card-spacer\"><h2>Product &amp; Parity Hub</h2>\
<p class=\"muted\">Explore offline provider catalogs, cross-surface workflows, settings schemas, migration guides, and enterprise security controls.</p>\
<div class=\"btn-row\">{}</div></section>\n",
            render_parity_hub_buttons(resolver, &[]),
        ));
    }
    s
}

pub(crate) const PARITY_HUB_LINKS: &[(&str, &str)] = &[
    ("/models/", "42-Provider Models"),
    ("/workflows/", "Multi-Surface Workflows"),
    ("/config/", "Settings &amp; DX"),
    ("/customizations/", "Customizations"),
    ("/ide/", "Native IDE &amp; RSCode"),
    ("/editor/", "Native Editor"),
    ("/zed/", "Zed &amp; Delta Parity"),
    ("/antigravity/", "Antigravity Parity"),
    ("/migrate/opencode/", "Migrate from OpenCode"),
    ("/migrate/t3code/", "Migrate from T3 Code"),
    ("/migrate/zed/", "Migrate from Zed"),
    ("/migrate/sublime/", "Migrate from Sublime"),
    ("/migrate/orca/", "Migrate from ORCA"),
    ("/migrate/vscode/", "Migrate from VS Code"),
    ("/migrate/antigravity/", "Migrate from Antigravity"),
    ("/enterprise/", "Enterprise Security"),
];

fn render_parity_hub_buttons(resolver: &UrlResolver, extra: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for &(route, label) in PARITY_HUB_LINKS.iter().chain(extra.iter()) {
        out.push_str(&format!(
            "<a class=\"btn\" href=\"{}\">{label}</a>",
            html_escape(&resolver.href(route)),
        ));
    }
    out
}

pub(crate) fn guide_eyebrow(slug: &str) -> Option<&'static str> {
    match slug {
        "sharbh" => Some("Guide &middot; Concept Brief"),
        "gtm" => Some("Guide &middot; GTM Strategy"),
        "business" => Some("Guide &middot; Business Model"),
        "enterprise" => Some("Guide &middot; Enterprise Architecture"),
        "identity" => Some("Guide &middot; Identity &amp; Sync"),
        "benchmarks" => Some("Guide &middot; 4D ADE Benchmark"),
        "platforms" => Some("Guide &middot; Dedicated Platforms"),
        "marketplace" => Some("Guide &middot; Marketplace"),
        "plugins" => Some("Guide &middot; Plugin Ecosystem"),
        "blobs" => Some("Guide &middot; Verified Blobs"),
        "inference" => Some("Guide &middot; Local Inference"),
        "venture" => Some("Guide &middot; Venture Readiness"),
        "sovereignty" => Some("Guide &middot; Sovereignty"),
        "airgap" => Some("Guide &middot; Air-Gap Bundles"),
        "proximity" => Some("Guide &middot; Proximity Mesh"),
        "swarm" => Some("Guide &middot; Swarm Lifecycle"),
        "settings" => Some("Guide &middot; Settings Matrix"),
        "journeys" => Some("Guide &middot; Dev Journeys"),
        "portal" => Some("Guide &middot; Web Platform"),
        "arcade" => Some("Guide &middot; Developer Arcade"),
        "icons" => Some("Guide &middot; Icon System"),
        "workbench" => Some("Guide &middot; Desktop Workbench"),
        "diligence" => Some("Guide &middot; Diligence Brief"),
        "proof" => Some("Guide &middot; Containment Proof"),
        "faq" => Some("Guide &middot; Enterprise FAQ"),
        "pilot" => Some("Guide &middot; Pilot Kit"),
        "mesh" => Some("Guide &middot; Compute Mesh"),
        "narrative" => Some("Guide &middot; Narrative Playbook"),
        "pitch" => Some("Guide &middot; Pitch Deck"),
        "sublime" => Some("Guide &middot; Sublime Parity"),
        "morph" => Some("Guide &middot; Morphing UI"),
        "voice" => Some("Guide &middot; Verbal Identity"),
        "t3code" => Some("Guide &middot; T3 Code Parity"),
        "zed" => Some("Guide &middot; Zed &amp; Delta Parity"),
        "showcase" => Some("Guide &middot; Live Showcase"),
        "replay" => Some("Guide &middot; Receipt Replay RFC"),
        "demo" => Some("Guide &middot; Demo Funnel RFC"),
        "testing" => Some("Guide &middot; Trinity TDD"),
        "architecture" => Some("Guide &middot; Master Architecture"),
        "renderer" => Some("Guide &middot; GUI Renderer"),
        "workflows" => Some("Guide &middot; Parallel Workflows"),
        "fix" => Some("Guide &middot; Fix Pipeline"),
        "roadmap" => Some("Guide &middot; Release Roadmap"),
        "brand" => Some("Guide &middot; Brand Spec"),
        "design-system" => Some("Guide &middot; Visual Design System"),
        "iconography" => Some("Guide &middot; Brand Iconography"),
        "voice-kit" => Some("Guide &middot; Verbal Identity Kit"),
        "fonts" => Some("Guide &middot; Nerd Font Guide"),
        "font-suite" => Some("Guide &middot; Font Suite Spec"),
        "agents" => Some("Guide &middot; Workspace Rules"),
        _ => None,
    }
}

fn render_doc_index_table(
    target: SiteTarget,
    title: &str,
    lead: &str,
    docs: &[DocPage],
    base: &str,
    resolver: &UrlResolver,
) -> String {
    let mut s = format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Docs</a> / {}</p>\n\
<h1>{} ({})</h1>\n<p class=\"lead\">{}</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Document</th><th>Summary</th><th>Source</th></tr></thead><tbody>\n",
        resolver.href("/"),
        resolver.href("/docs/"),
        html_escape(title),
        html_escape(title),
        docs.len(),
        html_escape(lead)
    );
    for d in docs {
        s.push_str(&format!(
            "<tr><td><a href=\"{}\"><strong>{}</strong></a><br><code class=\"muted\">{}</code></td><td>{}</td><td class=\"nowrap\"><a href=\"https://github.com/SharbhDev/sharbh/blob/main/{}\">GitHub</a></td></tr>\n",
            resolver.href(&doc_route(target, base, d)),
            html_escape(&d.title),
            html_escape(&d.slug),
            html_escape(&d.summary),
            html_escape(&d.rel_path)
        ));
    }
    s.push_str("</tbody></table></div>\n");
    s
}

fn render_research_index(data: &SiteData, p: &DocPrefix, resolver: &UrlResolver) -> String {
    let bib_route = format!("{}/references.bib", p.research);
    let mut res_body = format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Docs</a> / Research</p>\n\
<h1>Verified Research Catalog ({} Papers, {} Domain Briefs)</h1>\n\
<p class=\"lead\">Read full domain briefs in-site below, download <a href=\"{}\"><code>references.bib</code></a>, or filter verified papers with pure CSS.</p>\n\
<div class=\"grid grid-3 spotlight-grid\">\n",
        resolver.href("/"),
        resolver.href("/docs/"),
        data.catalog.papers.len(),
        data.research_briefs.len(),
        resolver.href(&bib_route)
    );
    for b in &data.research_briefs {
        res_body.push_str(&format!(
            "<a class=\"card-link\" href=\"{}\"><div><div class=\"eyebrow\">DOMAIN BRIEF</div><h3>{}</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">Read Brief {}</span></a>\n",
            resolver.href(&format!("{}/{}/", p.research, b.slug)),
            html_escape(&b.title),
            html_escape(&b.summary),
            icon("arrow-right")
        ));
    }
    res_body.push_str("</div>\n<h2>Verified Paper Catalog</h2>\n<input class=\"filter-input\" type=\"radio\" name=\"d\" id=\"d-all\" checked>");
    for dom in &data.catalog.domains {
        res_body.push_str(&format!(
            "<input class=\"filter-input\" type=\"radio\" name=\"d\" id=\"d-{}\">",
            html_escape(&dom.slug)
        ));
    }
    res_body.push_str(
        "<div class=\"filter-bar\"><label class=\"filter-pill\" for=\"d-all\">All</label>",
    );
    for dom in &data.catalog.domains {
        res_body.push_str(&format!(
            "<label class=\"filter-pill\" for=\"d-{}\">{}</label>",
            html_escape(&dom.slug),
            html_escape(&dom.slug)
        ));
    }
    res_body.push_str("</div>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Title</th><th>Domain</th><th>Tier</th><th>Published</th><th>Link</th></tr></thead><tbody>\n");
    for paper in &data.catalog.papers {
        res_body.push_str(&format!(
            "<tr data-d=\"{}\"><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"nowrap\">{}</td><td><a href=\"{}\" rel=\"noopener noreferrer\">Source</a></td></tr>\n",
            html_escape(&paper.domain),
            html_escape(&paper.title),
            html_escape(&paper.domain),
            html_escape(paper.trust_tier.as_str()),
            html_escape(&paper.published),
            html_escape(&sanitize_external_url(&paper.abs_url))
        ));
    }
    res_body.push_str("</tbody></table></div>\n");
    res_body
}

fn build_references_bib(data: &SiteData) -> String {
    if data.catalog.papers.is_empty() {
        return String::new();
    }
    let mut bib = String::new();
    for paper in &data.catalog.papers {
        bib.push_str(&format!(
            "@misc{{{},\n  title = {{{}}},\n  year = {{{}}},\n  url = {{{}}}\n}}\n\n",
            paper.bibtex_key(),
            paper.title,
            paper.published.chars().take(4).collect::<String>(),
            paper.abs_url
        ));
    }
    bib
}

fn build_llms_txt(data: &SiteData, p: &DocPrefix, resolver: &UrlResolver) -> String {
    let tagline = data
        .facts
        .narrative
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|n| n.positioning.tagline.as_str())
        .unwrap_or("Local-first pure-Rust runtime that isolates code agents with OS sandboxes, Cedar policies, scoped credential proxies, and instant /undo rollback.");
    let mut llms = format!(
        "# Sharbh\n\n> {tagline} Version: {}.\n\n## Core Principles\n",
        data.facts.version
    );
    for d in &data.principles_docs {
        llms.push_str(&format!(
            "- [{}]({})\n",
            d.title,
            resolver.canonical(&format!("{}/{}/", p.principles, d.slug))
        ));
    }
    llms.push_str("\n## Normative Specs\n");
    for d in &data.specs_docs {
        llms.push_str(&format!(
            "- [{}]({})\n",
            d.title,
            resolver.canonical(&format!("{}/{}/", p.specs, d.slug))
        ));
    }
    llms.push_str("\n## ADRs\n");
    for d in &data.adr_docs {
        llms.push_str(&format!(
            "- [{}]({})\n",
            d.title,
            resolver.canonical(&format!("{}/{}/", p.adr, d.slug))
        ));
    }
    llms.push_str("\n## Product Pages\n");
    for (route, label) in [
        ("/models/", "42-Provider Model Catalog"),
        ("/workflows/", "Multi-Surface Workflows"),
        ("/showcase/", "Morph Fidelity Showcase"),
        ("/learn/studio/", "Cedar Policy Live Studio (WASM)"),
        ("/config/", "Settings & DX Reference"),
        ("/migrate/opencode/", "OpenCode Migration Guide"),
        ("/migrate/t3code/", "T3 Code Migration Guide"),
        ("/zed/", "Zed & Zed Delta Parity"),
        ("/migrate/zed/", "Zed & Zed Delta Migration Guide"),
        ("/migrate/orca/", "ORCA Migration Guide"),
        ("/migrate/vscode/", "VS Code & RSCode Migration Guide"),
        ("/migrate/sublime/", "Sublime Text Migration Guide"),
        ("/editor/", "Native Editor Parity"),
        ("/ide/", "Native IDE & RSCode Parity"),
        ("/antigravity/", "Antigravity Full-Surface Parity"),
        ("/migrate/antigravity/", "Antigravity Migration Guide"),
        (
            "/customizations/",
            "Customizations, Rules, Skills, Hooks & MCP",
        ),
        ("/enterprise/", "Enterprise Security & Policy"),
    ] {
        llms.push_str(&format!("- [{label}]({})\n", resolver.canonical(route)));
    }
    llms.push_str(
        "\n## Sharbh Trinity Websites\n\
- [Sharbh (sharbh.dev)](https://sharbh.dev/)\n\
- [Sharbh Hub (hub.sharbh.dev)](https://hub.sharbh.dev/)\n\
- [Sharbh Marketplace (market.sharbh.dev)](https://market.sharbh.dev/)\n\
- [Sharbh App (app.sharbh.dev)](https://app.sharbh.dev/)\n\
- [Shulni (shulni.dev)](https://shulni.dev/)\n\
- [Shulni Hub (hub.shulni.dev)](https://hub.shulni.dev/)\n\
- [Shulni Marketplace (market.shulni.dev)](https://market.shulni.dev/)\n\
- [Shulni App (app.shulni.dev)](https://app.shulni.dev/)\n\
- [Prangri (prangri.dev)](https://prangri.dev/)\n\
- [Prangri Hub (hub.prangri.dev)](https://hub.prangri.dev/)\n\
- [Prangri Marketplace (market.prangri.dev)](https://market.prangri.dev/)\n\
- [Prangri App (app.prangri.dev)](https://app.prangri.dev/)\n",
    );
    llms
}

fn build_llms_full_txt(data: &SiteData) -> String {
    let mut llms_full = format!(
        "# Sharbh Normative Corpus (v{})\n\n> Normative guides, crate specs, ADRs, feature specs, and persona handbooks. Excludes competitor dossiers.\n",
        data.facts.version
    );
    let groups: &[&[DocPage]] = &[
        &data.guide_docs,
        &data.principles_docs,
        &data.specs_docs,
        &data.adr_docs,
        &data.feature_docs,
    ];
    for docs in groups {
        for d in *docs {
            if d.rel_path == "features/unified.md" {
                continue;
            }
            llms_full.push_str(&format!(
                "\n---\n\n<!-- source: {} -->\n{}\n",
                d.rel_path,
                strip_front_matter(&d.body_md).trim()
            ));
        }
    }
    for d in data.learn_handbooks.values() {
        llms_full.push_str(&format!(
            "\n---\n\n<!-- source: {} -->\n{}\n",
            d.rel_path,
            strip_front_matter(&d.body_md).trim()
        ));
    }
    llms_full
}

fn emit_showcase_route(
    ctx: &ShellCtx<'_>,
    data: &SiteData,
    p: &DocPrefix,
    pages: &mut BTreeMap<String, String>,
) {
    let morph_doc_href = ctx.resolver.href(&format!("{}/morph/", p.guides));
    let adr_slug = data
        .adr_docs
        .iter()
        .find(|d| d.rel_path == "adr/0021-morph.md")
        .map_or("0021-morph", |d| d.slug.as_str());
    let adr_href = ctx.resolver.href(&format!("{}/{adr_slug}/", p.adr));
    let surfaces_href = ctx.resolver.href(&format!("{}/surfaces/", p.specs));
    let contain_href = ctx.resolver.href("/contain/");
    let replay_route_href =
        if ctx.target == SiteTarget::Website && ctx.resolver.replay_sri.is_some() {
            Some(ctx.resolver.href("/contain/replay/"))
        } else {
            None
        };
    let play_href = match ctx.target {
        SiteTarget::Website => ctx.resolver.href("/learn/play/"),
        SiteTarget::GhPages => ctx.resolver.href("/games/"),
    };
    let body = crate::showcase::render_showcase_page(
        ctx.resolver,
        &morph_doc_href,
        &adr_href,
        &surfaces_href,
        &contain_href,
        replay_route_href.as_deref(),
        &play_href,
    );
    pages.insert(
        "/showcase/".to_owned(),
        page_shell(
            ctx,
            "/showcase/",
            "Morph Fidelity Showcase",
            "Interactive zero-JS showcase of Sharbh F0-F4 adaptive fidelity, Three-Zone Optical Graph, and uncapped VRR pacing.",
            &body,
        ),
    );
}

fn emit_contain_routes(
    ctx: &ShellCtx<'_>,
    data: &SiteData,
    p: &DocPrefix,
    pages: &mut BTreeMap<String, String>,
) {
    let href_fn = |r: &str| ctx.resolver.href(r);
    let proof_href = ctx.resolver.href(&format!("{}/proof/", p.guides));
    let morph_href = ctx.resolver.href(&format!("{}/morph/", p.guides));
    let diligence_href = ctx.resolver.href(&format!("{}/diligence/", p.guides));
    let pilot_href = ctx.resolver.href(&format!("{}/pilot/", p.guides));
    let replay_rfc_href = ctx.resolver.href(&format!("{}/replay/", p.guides));
    let replay_route_href =
        if ctx.target == SiteTarget::Website && ctx.resolver.replay_sri.is_some() {
            Some(ctx.resolver.href("/contain/replay/"))
        } else {
            None
        };
    let showcase_href = ctx.resolver.href("/showcase/");
    let play_href = match ctx.target {
        SiteTarget::Website => ctx.resolver.href("/learn/play/"),
        SiteTarget::GhPages => ctx.resolver.href("/games/"),
    };
    let links = crate::contain::ContainLinks {
        proof: &proof_href,
        morph: &morph_href,
        diligence: &diligence_href,
        pilot: &pilot_href,
        replay: replay_route_href.as_deref(),
        showcase: &showcase_href,
        play: &play_href,
    };
    let cat = &data.contain_catalog;

    let idx_desc = format!(
        "Compare an unprotected AI agent beside Sharbh across {} simulated Cedar policy scenarios (0 B JS).",
        cat.scenarios.len()
    );
    let idx_card_rel = "contain/og-index.png";
    let idx_card_url = ctx.resolver.asset(idx_card_rel);
    let idx_body = crate::contain::render_contain_index(cat, &href_fn, &links, &idx_card_url);
    pages.insert(
        "/contain/".to_owned(),
        page_shell_with_meta(
            ctx,
            "/contain/",
            "Attack vs. Contain",
            &idx_desc,
            &idx_body,
            ShellMeta {
                og_title: Some("Attack vs. Contain — Sharbh"),
                og_description: Some(&idx_desc),
                og_image: Some(idx_card_rel),
            },
        ),
    );

    if ctx.target == SiteTarget::Website
        && let Some(ref replay_sri) = ctx.resolver.replay_sri
    {
        let script_src = ctx.resolver.asset("replay/verify.js");
        let replay_body = crate::replay::render_replay_page(
            &href_fn,
            &proof_href,
            &replay_rfc_href,
            &showcase_href,
            &play_href,
            &script_src,
            replay_sri,
        );
        let replay_desc = "Verify signed audit.dsse.json bundles and containment receipts offline in browser memory.";
        pages.insert(
            "/contain/replay/".to_owned(),
            page_shell_with_meta(
                ctx,
                "/contain/replay/",
                "Offline Receipt Verifier — Attack vs. Contain",
                replay_desc,
                &replay_body,
                ShellMeta {
                    og_title: Some("Offline Receipt Verifier — Sharbh"),
                    og_description: Some(replay_desc),
                    og_image: Some(idx_card_rel),
                },
            ),
        );
    }

    for sc in &cat.scenarios {
        let route = format!("/contain/{}/", sc.slug);
        let title = format!("{} — Attack vs. Contain", sc.rung0_title);
        let card_rel = format!("contain/og-{}.png", sc.slug);
        let card_url = ctx.resolver.asset(&card_rel);
        let body = crate::contain::render_contain_scenario(cat, sc, &href_fn, &links, &card_url);
        pages.insert(
            route.clone(),
            page_shell_with_meta(
                ctx,
                &route,
                &title,
                &sc.og_description,
                &body,
                ShellMeta {
                    og_title: Some(&sc.og_title),
                    og_description: Some(&sc.og_description),
                    og_image: Some(&card_rel),
                },
            ),
        );
    }
}

fn build_gh_pages(
    data: &SiteData,
    mode: BuildMode,
    resolver: &UrlResolver,
    git_sha: &str,
    pages: &mut BTreeMap<String, String>,
    static_files: &mut BTreeMap<String, String>,
) -> Result<(), SiteError> {
    let p = doc_prefix_for(SiteTarget::GhPages);
    let route_map = build_doc_route_map(data, SiteTarget::GhPages, mode, &p);
    let dossier_link_mode = if mode == BuildMode::Full {
        DossierLinkMode::LocalAudit
    } else {
        DossierLinkMode::GitHub
    };
    let ctx = ShellCtx {
        target: SiteTarget::GhPages,
        resolver,
        data,
        git_sha,
    };
    let mut insert = |route: &str, title: &str, desc: &str, body: &str| {
        pages.insert(route.to_owned(), page_shell(&ctx, route, title, desc, body));
    };

    let total_docs = data.guide_docs.len()
        + data.principles_docs.len()
        + data.specs_docs.len()
        + data.adr_docs.len()
        + data.feature_docs.len()
        + data.research_briefs.len();
    let verdict_svg = render_verdict_bar_svg(
        data.facts.dossiers.supersede,
        data.facts.dossiers.foundation,
        data.facts.dossiers.interop,
        data.facts.dossiers.disqualified,
    );
    let heatmap_svg = render_subtrack_heatmap_svg(&data.tools, "/audit", &|r| resolver.href(r));
    let short_sha: String = git_sha.chars().take(7).collect();

    let home = format!(
        "<section class=\"hero-split\">\n\
<div>\n\
<div class=\"hero-pills\">\
<span class=\"status-pill\"><span class=\"beacon-dot\"></span>Telemetry Deck · v{} · <code>{}</code></span>\
</div>\n\
<h1 class=\"clip-title\"><span class=\"gradient-text\">Engineering &amp; Specification Deck</span></h1>\n\
<p class=\"lead\">Canonical Sharbh repository corpus: <strong>{total_docs} syntax-highlighted docs</strong>, {} verified papers, {}-tool clean-room audit, and <code>/llms.txt</code>.</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{}\">{} Browse {total_docs} Docs {}</a>\
<a class=\"btn\" href=\"{}\">{} Audit ({})</a>\
<a class=\"btn\" href=\"{}\"><code>/llms.txt</code></a>\
</div>\n\
</div>\n\
<div class=\"forge-beam\"><div class=\"ade-stage\">{}</div></div>\n\
</section>\n\
<section class=\"telemetry-rail\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{total_docs}</span><span class=\"rail-lbl\">Rendered Docs</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Tool Dossiers</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Verified Papers</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Crate Partition</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Specs + ADRs</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B</span><span class=\"rail-lbl\">JS / WASM</span></div>\
</div></section>\n\
<section class=\"verdict-card reveal-item\">\n\
<div class=\"eyebrow\">{} CLEAN-ROOM VERDICT DISTRIBUTION</div>\n\
<h3>{} Analyzed Tools Across Four Verdict Tiers</h3>\n\
{verdict_svg}\n\
<div class=\"verdict-legend\">\
<a class=\"legend-item\" href=\"{}\"><span class=\"legend-dot legend-dot--sup\"></span><strong>{}</strong> Supersede</a>\
<a class=\"legend-item\" href=\"{}\"><span class=\"legend-dot legend-dot--fnd\"></span><strong>{}</strong> Foundation</a>\
<a class=\"legend-item\" href=\"{}\"><span class=\"legend-dot legend-dot--int\"></span><strong>{}</strong> Interop</a>\
<a class=\"legend-item\" href=\"{}\"><span class=\"legend-dot legend-dot--dis\"></span><strong>{}</strong> Disqualified</a>\
</div>\n\
<p class=\"muted gtm-home-note\"><strong>{}/{} tools</strong> audited across 6 strategic frameworks (SWOT, STRIDE, TCO, JTBD, FMEA, GTM). <a href=\"{}\">Master GTM Strategy {}</a></p>\n\
</section>\n\
<section class=\"verdict-card reveal-item\">\n\
<div class=\"eyebrow\">CLICKABLE 20-SUBTRACK HEATMAP</div>\n\
<h3>Click Any Track Row to Inspect Filtered Dossiers</h3>\n\
<div class=\"diagram-wrap\">{heatmap_svg}</div>\n\
</section>\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">SPECIFICATION INDEX</div><h2>Explore Every Section In-Site</h2></div><a class=\"btn\" href=\"{}\">Open Docs Hub {}</a></div>\n\
<div class=\"grid grid-3 spotlight-grid reveal-item\">\n\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip\">{}</div><h3>Core Guides ({})</h3><p>Architecture, concept brief, renderer, roadmap, and design system.</p></div><span class=\"card-foot\">Read Guides {}</span></a>\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip icon-chip--info\">{}</div><h3>Crate Specs ({})</h3><p>Normative kernel, proto, PTY, sandbox, agent, and collab specs.</p></div><span class=\"card-foot\">Read Specs {}</span></a>\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip\">{}</div><h3>Accepted ADRs ({})</h3><p>UI, CRDTs, search, VT, transport, sandbox, and microVMs.</p></div><span class=\"card-foot\">Read ADRs {}</span></a>\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip icon-chip--ok\">{}</div><h3>Feature Specs ({})</h3><p>Terminal, editor, tokens, VCS, voice, and auth specs.</p></div><span class=\"card-foot\">Read Features {}</span></a>\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip icon-chip--info\">{}</div><h3>Research ({} Papers)</h3><p>{} domain briefs plus pure-CSS filter and BibTeX export.</p></div><span class=\"card-foot\">Browse Research {}</span></a>\
<a class=\"card-link\" href=\"{}\"><div><div class=\"icon-chip icon-chip--danger\">{}</div><h3>Interactive Games (4)</h3><p>Cedar Gatekeeper, Token Golf, Trishula Lattice, and CAS /undo.</p></div><span class=\"card-foot\">Launch Arcade {}</span></a>\
</div>\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">SHARBH TRINITY ARTWORK</div><h2>Shulni, Sharbh, and Prangri</h2></div><a class=\"btn\" href=\"{}\">Iconography {}</a></div>\n\
<div class=\"cinema-frame\"><img class=\"cinema-img\" src=\"{}\" alt=\"Sharbh Trinity banner showing Shulni, Sharbh, and Prangri\" width=\"1280\" height=\"720\" loading=\"lazy\"></div>\n\
<div class=\"grid grid-3\">\
<div class=\"gallery-card\"><img class=\"gallery-img--wide\" src=\"{}\" alt=\"Sharbh flagship hero artwork\" width=\"1344\" height=\"756\" loading=\"lazy\"><div class=\"gallery-label\"><span>Sharbh (sr / srx)</span><a href=\"{}\">hero.jpg</a></div></div>\
<div class=\"gallery-card\"><img class=\"gallery-img--portrait\" src=\"{}\" alt=\"Sharbh dark-oil face card portrait\" width=\"864\" height=\"1152\" loading=\"lazy\"><div class=\"gallery-label\"><span>Face Card</span><a href=\"{}\">face.jpg</a></div></div>\
<div class=\"gallery-card\"><img class=\"gallery-img--square\" src=\"{}\" alt=\"Sharbh emblem crest\" width=\"1024\" height=\"1024\" loading=\"lazy\"><div class=\"gallery-label\"><span>Crest Emblem</span><a href=\"{}\">emblem.jpg</a></div></div>\
</div>\n\
{nx_sections}",
        html_escape(&data.facts.version),
        html_escape(&short_sha),
        data.catalog.papers.len(),
        data.facts.dossiers.total,
        resolver.href("/docs/"),
        icon("book-open"),
        icon("arrow-right"),
        resolver.href("/audit/"),
        icon("search"),
        data.facts.dossiers.total,
        resolver.href("/llms.txt"),
        render_workspace_verify_panel(),
        data.facts.dossiers.total,
        data.catalog.papers.len(),
        data.facts.roadmap.total,
        data.specs_docs.len() + data.adr_docs.len(),
        icon("shield"),
        data.facts.dossiers.total,
        resolver.href("/audit/verdict/supersede/"),
        data.facts.dossiers.supersede,
        resolver.href("/audit/verdict/foundation/"),
        data.facts.dossiers.foundation,
        resolver.href("/audit/verdict/interop/"),
        data.facts.dossiers.interop,
        resolver.href("/audit/verdict/disqualified/"),
        data.facts.dossiers.disqualified,
        data.six_framework_tool_count,
        data.tools.len(),
        resolver.href("/guides/gtm/"),
        icon("arrow-right"),
        resolver.href("/docs/"),
        icon("arrow-right"),
        resolver.href("/guides/"),
        icon("compass"),
        data.guide_docs.len(),
        icon("arrow-right"),
        resolver.href("/specs/"),
        icon("cpu"),
        data.specs_docs.len(),
        icon("arrow-right"),
        resolver.href("/adr/"),
        icon("file-text"),
        data.adr_docs.len(),
        icon("arrow-right"),
        resolver.href("/features/"),
        icon("layers"),
        data.feature_docs.len(),
        icon("arrow-right"),
        resolver.href("/research/"),
        icon("sparkles"),
        data.catalog.papers.len(),
        data.research_briefs.len(),
        icon("arrow-right"),
        resolver.href("/games/"),
        icon("gamepad-2"),
        icon("arrow-right"),
        resolver.href("/guides/iconography/"),
        icon("arrow-right"),
        resolver.asset("brand/trinity-banner.jpg"),
        resolver.asset("brand/hero.jpg"),
        resolver.asset("brand/hero.jpg"),
        resolver.asset("brand/face.jpg"),
        resolver.asset("brand/face.jpg"),
        resolver.asset("brand/emblem.jpg"),
        resolver.asset("brand/emblem.jpg"),
        nx_sections = render_sharbh_nx_sections(SiteTarget::GhPages, resolver),
    );
    insert(
        "/",
        "Engineering Docs",
        "Sharbh engineering telemetry deck, specs, ADRs, research, audit, and games.",
        &home,
    );
    insert(
        "/docs/",
        "Documentation Hub",
        "Full rendered Sharbh documentation hub.",
        &render_docs_hub(SiteTarget::GhPages, data, &p, resolver),
    );
    insert(
        "/guides/",
        "Core Guides",
        "Core architecture guides.",
        &render_doc_index_table(
            SiteTarget::GhPages,
            "Core Architecture Guides",
            "Essential overview, architecture, roadmap, brand system, and rules.",
            &data.guide_docs,
            p.guides,
            resolver,
        ),
    );
    insert(
        "/principles/",
        "Core Principles",
        "Normative Sharbh core principles.",
        &render_doc_index_table(
            SiteTarget::GhPages,
            "Core Principles",
            "Normative constitution across clean-room licensing, confinement, verification, and ergonomics.",
            &data.principles_docs,
            p.principles,
            resolver,
        ),
    );
    insert(
        "/specs/",
        "Crate Specs",
        "Normative Rust crate specifications.",
        &render_doc_index_table(
            SiteTarget::GhPages,
            "Normative Crate Specifications",
            "Security invariants, kernel design, protocol contracts, and surfaces.",
            &data.specs_docs,
            p.specs,
            resolver,
        ),
    );
    insert(
        "/adr/",
        "ADRs",
        "Accepted Sharbh ADRs.",
        &render_doc_index_table(
            SiteTarget::GhPages,
            "Architecture Decision Records",
            "All accepted architectural decisions with rationale and trade-offs.",
            &data.adr_docs,
            p.adr,
            resolver,
        ),
    );
    insert(
        "/features/",
        "Feature Specs",
        "Sharbh feature specs.",
        &render_doc_index_table(
            SiteTarget::GhPages,
            "Feature Specifications",
            "Complete subsystem specs across terminal, editor, tokens, VCS, and voice.",
            &data.feature_docs,
            p.features,
            resolver,
        ),
    );

    insert(
        "/research/",
        "Research Catalog",
        "Verified academic paper catalog and full in-site domain briefs.",
        &render_research_index(data, &p, resolver),
    );
    static_files.insert(
        "research/references.bib".to_owned(),
        build_references_bib(data),
    );
    insert(
        "/search/",
        "Search Directory",
        "Zero-JavaScript cross-corpus directory across dossiers, ADRs, specs, guides, features, and verified papers.",
        &render_search_directory(SiteTarget::GhPages, data, &p, resolver, dossier_link_mode),
    );

    let audit_body = render_tool_explorer(
        data,
        resolver,
        "/audit",
        "/guides/gtm/",
        "Clean-Room Tool Audit",
        "All analyzed tools grouped by verdict tier and 20 canonical sub-tracks.",
        dossier_link_mode,
    );
    insert(
        "/audit/",
        "Clean-Room Audit",
        "Sharbh clean-room tool repository audit.",
        &audit_body,
    );

    let href_fn = |r: &str| resolver.href(r);
    let prefix = format!("<a href=\"{}\">Home</a> / ", resolver.href("/"));
    insert(
        "/games/",
        "Interactive Games",
        "Four pure-HTML/CSS Sharbh simulators.",
        &render_games_arcade(&data.scenarios, &href_fn, "/games", &prefix),
    );
    for sc in &data.scenarios {
        let html = render_drill(sc, &data.scenarios, &route_map, &href_fn, "/games", false);
        insert(
            &format!("/games/{}/", sc.game),
            &sc.title,
            &sc.subtitle,
            &html,
        );
    }

    let full_links = if mode == BuildMode::Full {
        format!(
            "<li><a href=\"{}\">llms-full.txt</a> — Full normative Markdown corpus (excludes competitor dossiers).</li>\n\
<li><a href=\"{}\">rss.xml</a> — Changelog RSS 2.0 feed.</li>\n",
            resolver.href("/llms-full.txt"),
            resolver.href("/rss.xml")
        )
    } else {
        String::new()
    };
    let ref_body = format!(
        "<h1>Repository Reference and Governance</h1>\n<ul>\n\
<li><a href=\"{}\">AGENTS.md (in-site)</a> — Workspace rules and ASD-STE100 standard.</li>\n\
<li><a href=\"{}\">Brand Design System (in-site)</a> — 7 polarity themes and CVD floors.</li>\n\
{full_links}\
<li><a href=\"https://github.com/SharbhDev/sharbh/blob/main/CONTRIBUTING.md\">CONTRIBUTING.md</a> — Signed commit policy.</li>\n\
<li><a href=\"https://github.com/SharbhDev/sharbh/blob/main/SECURITY.md\">SECURITY.md</a> — Disclosure policy.</li>\n\
</ul>\n",
        resolver.href("/guides/agents/"),
        resolver.href("/guides/design-system/")
    );
    insert(
        "/reference/",
        "Reference",
        "Governance and security reference.",
        &ref_body,
    );

    static_files.insert("llms.txt".to_owned(), build_llms_txt(data, &p, resolver));
    static_files.insert(
        "rss.xml".to_owned(),
        render_changelog_rss(&data.changelog_md, resolver, &data.facts.version),
    );

    let not_found = format!(
        "<h1>404 — Page Not Found</h1>\n<p>Return to <a href=\"{}\">Telemetry Home</a>, <a href=\"{}\">Docs Hub</a>, or <a href=\"{}\">Games</a>.</p>\n",
        resolver.href("/"),
        resolver.href("/docs/"),
        resolver.href("/games/")
    );
    insert("/404.html", "Not Found", "Page not found.", &not_found);

    if mode == BuildMode::Full {
        static_files.insert("llms-full.txt".to_owned(), build_llms_full_txt(data));
    }

    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Guides",
        p.guides,
        &data.guide_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Principles",
        p.principles,
        &data.principles_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Specs",
        p.specs,
        &data.specs_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "ADRs",
        p.adr,
        &data.adr_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Features",
        p.features,
        &data.feature_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Research",
        p.research,
        &data.research_briefs,
        pages,
    );
    insert_facet_pages(
        data,
        SiteTarget::GhPages,
        resolver,
        git_sha,
        "/audit",
        dossier_link_mode,
        pages,
    );
    if mode == BuildMode::Full {
        emit_audit_dossiers(&ctx, data, &route_map, "/audit", "/guides/gtm/", pages)?;
    }
    emit_contain_routes(&ctx, data, &p, pages);
    emit_showcase_route(&ctx, data, &p, pages);
    static_files.insert(
        "schema/ide.json".to_owned(),
        IDE_SETTINGS_SCHEMA_JSON.to_owned(),
    );
    pages.insert(
        "/ide/".to_owned(),
        page_shell(
            &ctx,
            "/ide/",
            "Native IDE & RSCode Parity",
            "Complete clean-room pure-Rust IDE parity with RSCode across views, workflows, UX, DX, settings, and six surfaces.",
            &render_ide_parity_body(resolver, SiteTarget::GhPages, &p),
        ),
    );
    pages.insert(
        "/fonts/".to_owned(),
        page_shell(
            &ctx,
            "/fonts/",
            "Sharbh Nerd Font Live Specimen",
            "Zero-JS interactive specimen for Sharbh clean-room Apache-2.0 Nerd Fonts and WOFF 1.0 slices.",
            &render_fonts_specimen_page(resolver, SiteTarget::GhPages, &p),
        ),
    );
    Ok(())
}

const IDE_SETTINGS_SCHEMA_JSON: &str = "{\n\
  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n\
  \"title\": \"Sharbh IDE & RSCode Parity Settings\",\n\
  \"type\": \"object\",\n\
  \"additionalProperties\": false,\n\
  \"properties\": {\n\
    \"editor.minimap.enabled\": { \"type\": \"boolean\", \"default\": true },\n\
    \"breadcrumbs.enabled\": { \"type\": \"boolean\", \"default\": true },\n\
    \"editor.stickyScroll.enabled\": { \"type\": \"boolean\", \"default\": true },\n\
    \"editor.wordWrap\": { \"enum\": [\"off\", \"on\", \"bounded\"], \"default\": \"off\" },\n\
    \"editor.tabSize\": { \"type\": \"integer\", \"minimum\": 1, \"maximum\": 16, \"default\": 4 },\n\
    \"workbench.zenMode\": { \"type\": \"boolean\", \"default\": false },\n\
    \"workbench.centeredLayout\": { \"type\": \"boolean\", \"default\": false },\n\
    \"workbench.bottomDrawerTab\": { \"enum\": [\"terminal\", \"problems\", \"output\", \"debug_console\", \"tasks\", \"processes\"], \"default\": \"terminal\" },\n\
    \"security.workspace.trust.enabled\": { \"type\": \"boolean\", \"default\": true },\n\
    \"tasks.autoRunDenied\": { \"type\": \"boolean\", \"default\": true },\n\
    \"i18n.locale\": { \"type\": \"string\", \"default\": \"en\" },\n\
    \"profile.active\": { \"type\": \"string\", \"default\": \"Default\" }\n\
  }\n\
}\n";

fn render_ide_parity_body(resolver: &UrlResolver, target: SiteTarget, p: &DocPrefix) -> String {
    let links = match target {
        SiteTarget::Website => format!(
            "<p><a class=\"btn\" href=\"{}\">VS Code &amp; RSCode Migration {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Config {}</a> <a class=\"btn\" href=\"{}\">IDE JSON Schema {}</a> <a class=\"btn\" href=\"{}\">Benchmarks {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
            resolver.href("/migrate/vscode/"),
            icon("arrow-right"),
            resolver.href("/config/"),
            icon("arrow-right"),
            resolver.href("/schema/ide.json"),
            icon("arrow-right"),
            resolver.href("/benchmarks/"),
            icon("arrow-right"),
            resolver.href("/downloads/"),
            icon("arrow-right"),
        ),
        SiteTarget::GhPages => format!(
            "<p><a class=\"btn\" href=\"{}\">Docs {}</a> <a class=\"btn\" href=\"{}\">Audit Index {}</a> <a class=\"btn\" href=\"{}\">IDE JSON Schema {}</a></p>\n",
            resolver.href(&format!("{}/", p.guides)),
            icon("arrow-right"),
            resolver.href("/audit/"),
            icon("arrow-right"),
            resolver.href("/schema/ide.json"),
            icon("arrow-right"),
        ),
    };
    format!(
        "<h1>Native IDE &amp; RSCode Parity</h1>\n\
<p class=\"lead\">Sharbh delivers complete clean-room pure-Rust IDE parity with RSCode across desktop, CLI, TUI, Web, mobile, and read-only TV surfaces with zero Electron shell, zero Bun extension host, and zero telemetry.</p>\n\
<div class=\"alert alert-info\"><strong>Epistemic Honesty:</strong> Sharbh runtime memory and startup numbers stay <code>Unmeasured (Pre-Receipt)</code> until Checkpoint <code>0C</code> emits a signed <code>bench-hooks</code> receipt.</div>\n\
<h2>Six-Surface Native IDE Coverage</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Surface</th><th>IDE Capabilities</th><th>Security Posture</th></tr></thead><tbody>\
<tr><td>Desktop GPUI (<code>srx-ui</code>)</td><td>Editor grid, pinned tabs, Zen Mode, breadcrumbs, minimap, sticky scroll, Quick Diff, 6-tab bottom drawer, Debug/Tests/Notebooks/Plugins inspector, 10-section Settings modal</td><td>Zero in-process OS WebViews; fail-closed <code>WorkspaceTrustStore</code></td></tr>\
<tr><td>CLI (<code>srx ide</code>)</td><td><code>status</code>, <code>import-vscode</code>, <code>tasks list|plan</code>, <code>settings</code>, <code>keybindings</code>, <code>profiles</code>, <code>trust</code>, <code>i18n</code></td><td>Dry-run default; <code>auto_run_denied = true</code>; <code>0600</code> writes</td></tr>\
<tr><td>TUI (<code>srx-tui</code>)</td><td><code>/ide</code>, <code>/tasks</code>, <code>/problems</code>, <code>/settings</code>, <code>/keybindings</code>, <code>/trust</code>, <code>/import-vscode</code>, <code>/zen</code></td><td>Pure Ratatui; zero ANSI/BiDi leaks</td></tr>\
<tr><td>Web IDE (<code>srx-web</code>)</td><td><code>GET /api/v1/ide/state</code>, <code>POST /api/v1/ide/import-vscode</code>, semantic HTML/CSS workbench panel</td><td>Strict CSP; zero cookies or Web Storage</td></tr>\
<tr><td>Mobile &amp; Tablet</td><td>Companion workspace monitoring, approvals, and read-only diffs</td><td>Hardware-backed biometric approvals</td></tr>\
<tr><td>TV Kiosk</td><td>10-foot wallboard status with read-only layout toggles</td><td><code>TvKioskReadOnly</code> blocks all mutations</td></tr>\
</tbody></table></div>\n\
<h2>Views &amp; Workflows Matrix</h2>\n\
<div class=\"card-grid\">\
<article class=\"card\"><h3>Editor Core &amp; Chrome</h3><p>Rope buffer, multi-cursor, undo/redo, find/replace, indent folds, bracket spans, wrapping, 3-way merge, Quick Diff gutter, breadcrumbs, minimap, sticky scroll, tab pinning, and Zen Mode.</p></article>\
<article class=\"card\"><h3>Native LSP, DAP &amp; Tests</h3><p>Pure-Rust JSON-RPC 2.0 LSP client, Problems panel, DAP breakpoints/variables/stack/disassembly/scrubbed console, Test Explorer with failure peek, coverage gutter, and continuous watch.</p></article>\
<article class=\"card\"><h3>Notebooks &amp; Previews</h3><p>Read-only <code>.ipynb</code> inspection gated by BLAKE3 trust grants. Out-of-process preview switcher: Markdown Sync, Visual PDF, capability-gated Media Carousel, and <code>PreviewUrlGuard</code> Simple Browser.</p></article>\
<article class=\"card\"><h3>Tasks, Output &amp; Processes</h3><p><code>.srx/tasks.toml</code> and passive <code>.vscode/tasks.json</code> import, topological planning with cycle detection, secret-scrubbed 4,096-line Output channels, and Process Explorer with protected daemon guards.</p></article>\
<article class=\"card\"><h3>Settings, Keybindings &amp; i18n</h3><p>Scoped <code>UserGlobal</code>/<code>Workspace</code> settings (tighten-only security keys), Modified Only and Raw View toggles, keybinding conflict detection, profiles, multi-root workspaces, and <code>LocaleTag</code> fallback.</p></article>\
<article class=\"card\"><h3>WASI 0.3 Plugins</h3><p>Signed plugin manifests with declared capability grants, fuel limits, and memory caps. Zero unsandboxed JS extension host.</p></article>\
</div>\n\
<h2>Honest Comparison Table</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Metric / Capability</th><th>Sharbh v0.1.0 Target</th><th>RSCode v1.151.0.5</th><th>VS Code</th><th>Zed</th></tr></thead><tbody>\
<tr><td>90 s Footprint (M1 Max median)</td><td><span class=\"status-pill status-pill--warn\">Unmeasured (Pre-Receipt)</span></td><td><code>234 MiB</code></td><td><code>741 MiB</code></td><td><code>176 MiB</code></td></tr>\
<tr><td>Startup Ready (M1 Max median)</td><td><span class=\"status-pill status-pill--warn\">Unmeasured (Pre-Receipt)</span></td><td><code>1.79 s</code></td><td><code>11.99 s</code></td><td><code>2.36 s</code></td></tr>\
<tr><td>Extension Runtime</td><td>Native Rust + <code>WASI 0.3</code></td><td>Bun <code>1.4.5</code> (<code>~81 MiB</code>)</td><td>Node.js</td><td>WASM + Native</td></tr>\
<tr><td>AI, Agents, MCP &amp; Remote</td><td>Full 16-track ADE</td><td>Removed by design</td><td>Cloud extensions</td><td>Partial</td></tr>\
<tr><td>Telemetry Posture</td><td>Zero telemetry by default</td><td>Stubbed inert</td><td>Enabled by default</td><td>Opt-out</td></tr>\
<tr><td>Surface Reach</td><td>CLI, TUI, Desktop, Web, Mobile, TV</td><td>Desktop only</td><td>Desktop + Web</td><td>Desktop only</td></tr>\
</tbody></table></div>\n\
<p class=\"muted\">Competitor M1 Max medians cited from audited <code>dossiers/rscode/README.md</code> (<code>port/results/project/benchmark.md</code>, median of 5 runs).</p>\n\
<h2>Migrate from VS Code or RSCode</h2>\n\
<ol class=\"prose\">\
<li>Inspect detected configs without mutating files: <code>srx ide status</code></li>\
<li>Preview passive JSONC import (blocks telemetry/security keys and forces <code>auto_run_denied = true</code>): <code>srx ide import-vscode</code></li>\
<li>Write reviewed output to <code>.srx/imported-vscode.toml</code>: <code>srx ide import-vscode --apply</code></li>\
<li>Review task dependency plans under Restricted Mode: <code>srx ide tasks plan --task build --trusted</code></li>\
<li>Choose Standard, Vim, or Helix keymap presets inside Settings &rarr; Keybindings.</li>\
</ol>\n\
<h2>Verify Parity Locally</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx ide status --json</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo test -p srx-drive ver_surf_68_rscode_complete_parity_gate</span></span></code></pre></div>\n\
{links}"
    )
}

fn build_website(
    data: &SiteData,
    mode: BuildMode,
    resolver: &UrlResolver,
    git_sha: &str,
    pages: &mut BTreeMap<String, String>,
    static_files: &mut BTreeMap<String, String>,
) -> Result<(), SiteError> {
    let p = doc_prefix_for(SiteTarget::Website);
    let route_map = build_doc_route_map(data, SiteTarget::Website, mode, &p);
    let dossier_link_mode = if mode == BuildMode::Full {
        DossierLinkMode::LocalTools
    } else {
        DossierLinkMode::GitHub
    };
    let ctx = ShellCtx {
        target: SiteTarget::Website,
        resolver,
        data,
        git_sha,
    };
    let mut insert = |route: &str, title: &str, desc: &str, body: &str| {
        pages.insert(route.to_owned(), page_shell(&ctx, route, title, desc, body));
    };

    let total_docs = data.guide_docs.len()
        + data.principles_docs.len()
        + data.specs_docs.len()
        + data.adr_docs.len()
        + data.feature_docs.len()
        + data.research_briefs.len();
    let verdict_svg = render_verdict_bar_svg(
        data.facts.dossiers.supersede,
        data.facts.dossiers.foundation,
        data.facts.dossiers.interop,
        data.facts.dossiers.disqualified,
    );

    let stage_badge = if data.release_manifest.is_some() {
        format!(
            "<div class=\"hero-badge hero-badge--ok\"><span class=\"beacon-dot\"></span><span>SHARBH</span><span class=\"hero-sep\" aria-hidden=\"true\">&middot;</span><span>v{}</span><span class=\"hero-sep\" aria-hidden=\"true\">&middot;</span><span>Signed Release Active</span></div>",
            html_escape(&data.facts.version)
        )
    } else {
        format!(
            "<div class=\"hero-badge\"><span class=\"beacon-dot\"></span><span>SHARBH</span><span class=\"hero-sep\" aria-hidden=\"true\">&middot;</span><span>PURE-RUST ADE</span><span class=\"hero-sep\" aria-hidden=\"true\">&middot;</span><span>v{} Pre-GA</span></div>",
            html_escape(&data.facts.version)
        )
    };

    let (telemetry_js_lbl, ledger_portal_desc) = if resolver.arcade_integrity.is_some() {
        ("Non-Arcade JS", "scoped WebGL2 arcade")
    } else {
        ("Client JS", "0 B JS / WASM portal")
    };
    let default_narrative = srx_docgen::narrative::NarrativeLedger::default();
    let nar = data
        .facts
        .narrative
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .unwrap_or(&default_narrative);
    let active_cta = if data.release_manifest.is_some() {
        &nar.cta.ga
    } else {
        &nar.cta.pre_ga
    };
    let primary_cta_href = if active_cta.primary_href.starts_with('/') {
        resolver.href(&active_cta.primary_href)
    } else {
        active_cta.primary_href.clone()
    };
    let secondary_cta_href = if active_cta.secondary_href.starts_with('/') {
        resolver.href(&active_cta.secondary_href)
    } else {
        active_cta.secondary_href.clone()
    };
    let tertiary_cta_href = if active_cta.tertiary_href.starts_with('/') {
        resolver.href(&active_cta.tertiary_href)
    } else {
        active_cta.tertiary_href.clone()
    };
    let mut pillars_html = String::new();
    for pillar in &nar.proof_pillars {
        let (pill_cls, pill_txt) = match pillar.status.as_str() {
            "built_today" => ("status-pill--ok", "Built Today"),
            "measured" => ("status-pill--ok", "Measured"),
            _ => ("status-pill--info", "v0.1.0 CI Exit Budgets"),
        };
        let eyebrow_html = if pill_txt.eq_ignore_ascii_case(&pillar.evidence) {
            format!("<span class=\"status-pill {pill_cls}\">{pill_txt}</span>")
        } else {
            format!(
                "<span class=\"status-pill {pill_cls}\">{pill_txt}</span> &middot; {}",
                html_escape(&pillar.evidence)
            )
        };
        pillars_html.push_str(&format!(
            "<div class=\"card\"><div class=\"eyebrow\">{eyebrow_html}</div><h3>{}</h3><p class=\"muted\"><strong>Problem:</strong> {}</p><p>{}</p></div>\n",
            html_escape(&pillar.title),
            html_escape(&pillar.problem),
            html_escape(&pillar.mechanism),
        ));
    }
    let proof_strip_html = if pillars_html.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"reveal-card\"><div class=\"grid grid-3\">\n{pillars_html}</div></section>\n"
        )
    };
    let mut trinity_cards_html = String::new();
    for w in &nar.trinity.wings {
        if w.id == "sharbh" {
            trinity_cards_html.push_str(&format!(
                "<div class=\"card card--active\"><div><div class=\"eyebrow\">{} &middot; {} (Primary Focus)</div><h3>{}</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">sharbh.dev</span></div>\n",
                html_escape(&w.role),
                html_escape(&w.code),
                html_escape(&w.name),
                html_escape(&w.blurb),
            ));
        } else {
            let host = w.url.trim_start_matches("https://").trim_end_matches('/');
            trinity_cards_html.push_str(&format!(
                "<a class=\"card-link\" href=\"{}\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">{} &middot; {}</div><h3>{}</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">{host} {}</span></a>\n",
                html_escape(&w.url),
                html_escape(&w.role),
                html_escape(&w.code),
                html_escape(&w.name),
                html_escape(&w.blurb),
                icon("arrow-right"),
            ));
        }
    }
    if trinity_cards_html.is_empty() {
        trinity_cards_html = format!(
            "<div class=\"card card--active\"><div><div class=\"eyebrow\">ACT-1 PRODUCT &middot; sr / srx (Primary Focus)</div><h3>Sharbh</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">sharbh.dev</span></div>\n\
<a class=\"card-link\" href=\"https://prangri.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">TRACK B GUI TOOLKIT &middot; pn</div><h3>Prangri</h3><p class=\"muted\">Security-hardened Apache-2.0 Shulni (.sn) UI toolkit for 512 MiB ARM boards, mobile, tablet, 120 Hz desktops, web, and TV.</p></div><span class=\"card-foot\">prangri.dev {}</span></a>\n\
<a class=\"card-link\" href=\"https://shulni.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">TRACK B SYSTEMS LANGUAGE &middot; sn / .sn</div><h3>Shulni</h3><p class=\"muted\">Independent systems language that compiles explicit effects to strict ISO C11 for constrained hardware.</p></div><span class=\"card-foot\">shulni.dev {}</span></a>\n",
            html_escape(&nar.positioning.tagline),
            icon("arrow-right"),
            icon("arrow-right"),
        );
    }

    let verify_studio_btn = if resolver.island_assets.is_some() {
        format!(
            " <a class=\"btn\" href=\"{}\">Launch Live Policy Studio {}</a>",
            resolver.href("/learn/studio/"),
            icon("arrow-right"),
        )
    } else {
        String::new()
    };
    let verify_replay_btn = if resolver.replay_sri.is_some() {
        format!(
            " <a class=\"btn\" href=\"{}\">Offline Receipt Verifier {}</a>",
            resolver.href("/contain/replay/"),
            icon("arrow-right"),
        )
    } else {
        String::new()
    };
    let verify_links = format!(
        "<div class=\"btn-row\"><a class=\"btn\" href=\"{}\">Attack vs. Contain {}</a>{verify_studio_btn}{verify_replay_btn}</div>",
        resolver.href("/contain/"),
        icon("arrow-right"),
    );

    let home = format!(
        "<section class=\"apple-hero\">\n\
<img class=\"hero-mark\" src=\"{}\" alt=\"\" width=\"64\" height=\"64\">\
{stage_badge}\
<h1 class=\"clip-title\"><span class=\"gradient-text\">{}</span></h1>\
<p class=\"lead\">{}</p>\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{}\">{} {}</a>\
<a class=\"btn\" href=\"{}\">{} {}</a>\
<a class=\"btn\" href=\"{}\">{} {}</a>\
</div>\
<div class=\"apple-hero-stage forge-beam\"><div class=\"ade-stage\">\
<input class=\"wb-radio\" type=\"radio\" name=\"wb\" id=\"wb-5\" checked>\
<input class=\"wb-radio\" type=\"radio\" name=\"wb\" id=\"wb-1\">\
<input class=\"wb-radio\" type=\"radio\" name=\"wb\" id=\"wb-4\">\
<input class=\"wb-radio\" type=\"radio\" name=\"wb\" id=\"wb-2\">\
<input class=\"wb-radio\" type=\"radio\" name=\"wb\" id=\"wb-3\">\
<div class=\"ade-topbar\">\
<div class=\"ade-dots\"><span class=\"ade-dot ade-dot--r\"></span><span class=\"ade-dot ade-dot--y\"></span><span class=\"ade-dot ade-dot--g\"></span></div>\
<div class=\"ade-tabs\">\
<label class=\"ade-tab\" for=\"wb-5\">Attack vs. Contain</label>\
<label class=\"ade-tab\" for=\"wb-1\">Workspace Verify</label>\
<label class=\"ade-tab\" for=\"wb-4\">Risk-Sorted Diff</label>\
<label class=\"ade-tab\" for=\"wb-2\">Topology</label>\
<label class=\"ade-tab\" for=\"wb-3\">Design Budgets</label>\
</div></div>\
<div class=\"ade-panes\">\
<div class=\"ade-pane ade-pane-5\">{}</div>\
<div class=\"ade-pane ade-pane-1\">{}</div>\
<div class=\"ade-pane ade-pane-4\">{}</div>\
<div class=\"ade-pane ade-pane-2\">{}</div>\
<div class=\"ade-pane ade-pane-3\">{}</div>\
</div></div></div>\n\
</section>\n\
<section class=\"telemetry-rail\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Workspace Crates</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">6</span><span class=\"rail-lbl\">Native Surfaces</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Audited Tools</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Verified Papers</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{total_docs}</span><span class=\"rail-lbl\">Normative Docs</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B</span><span class=\"rail-lbl\">{telemetry_js_lbl}</span></div>\
</div></section>\n\
{proof_strip_html}\
<section class=\"stack-stage\">\n\
<input class=\"plane-radio\" type=\"radio\" name=\"plane\" id=\"plane-1\">\
<input class=\"plane-radio\" type=\"radio\" name=\"plane\" id=\"plane-2\" checked>\
<input class=\"plane-radio\" type=\"radio\" name=\"plane\" id=\"plane-3\">\
<input class=\"plane-radio\" type=\"radio\" name=\"plane\" id=\"plane-4\">\
<div class=\"stack-sticky\">\
<div class=\"px-slow\">\
<div class=\"eyebrow\">FOUR-PLANE CONTAINMENT</div>\
<h2>Four Isolated Planes, One Daemon</h2>\
<p class=\"lead\">Sharbh separates untrusted tool runs from host keys and workspace history. Scroll to expand the stack, or pick any plane to inspect what it guards.</p>\
<div class=\"stack-pills\"><label class=\"status-pill status-pill--accent\" for=\"plane-4\">Plane 4 &middot; Six Surfaces</label><label class=\"status-pill status-pill--info\" for=\"plane-3\">Plane 3 &middot; Encrypted Relay</label><label class=\"status-pill status-pill--warn\" for=\"plane-2\">Plane 2 &middot; Policy Kernel</label><label class=\"status-pill status-pill--ok\" for=\"plane-1\">Plane 1 &middot; OS Sandbox</label></div>\
<div class=\"plane-inspector\">\
<div class=\"plane-detail plane-detail-1\"><strong>Plane 01 &middot; OS Sandbox</strong><p>Runs agent commands inside isolated worktrees with Linux Landlock/seccomp or macOS Seatbelt so host keys stay unreachable.</p></div>\
<div class=\"plane-detail plane-detail-2\"><strong>Plane 02 &middot; Policy Kernel (<code>srxd</code>)</strong><p>Checks every request with fail-closed Cedar rules and records atomic file checkpoints so <code>/undo</code> restores state without rewriting audit history.</p></div>\
<div class=\"plane-detail plane-detail-3\"><strong>Plane 03 &middot; Encrypted Relay</strong><p>Carries typed RPC traffic over end-to-end encrypted channels so remote devices approve actions without exposing plaintext code.</p></div>\
<div class=\"plane-detail plane-detail-4\"><strong>Plane 04 &middot; Six Surfaces</strong><p>Projects the same workspace across CLI, TUI, Desktop GUI, Web, Mobile, and TV with zero duplicate daemon logic.</p></div>\
</div>\
</div>\
<div class=\"stack-scene\"><div class=\"stack-iso\">\
<label class=\"stack-layer stack-l1\" for=\"plane-1\"><span class=\"stack-tag\">PLANE 01 &middot; SANDBOX</span><span class=\"stack-title\">OS Sandbox &middot; Isolated Worktree</span></label>\
<label class=\"stack-layer stack-l2\" for=\"plane-2\"><span class=\"stack-tag\">PLANE 02 &middot; KERNEL</span><span class=\"stack-title\">Policy Kernel &middot; Atomic /undo</span></label>\
<label class=\"stack-layer stack-l3\" for=\"plane-3\"><span class=\"stack-tag\">PLANE 03 &middot; TRANSPORT</span><span class=\"stack-title\">Typed IPC &middot; Encrypted Relay</span></label>\
<label class=\"stack-layer stack-l4\" for=\"plane-4\"><span class=\"stack-tag\">PLANE 04 &middot; SURFACES</span><span class=\"stack-title\">CLI &middot; TUI &middot; GUI &middot; Web &middot; Mobile &middot; TV</span></label>\
</div></div>\
</div>\n\
</section>\n\
<section class=\"reveal-card\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">SPECIFIED TARGETS &amp; CLEAN-ROOM AUDIT</div><h2>Measured Facts vs. v0.1.0 CI Exit Budgets</h2></div><a class=\"btn\" href=\"{}\">Read Specs {}</a></div>\
<div class=\"bento-12 reveal-item\">\
<div class=\"card span-6\">\
<div class=\"eyebrow\">v0.1.0 CI EXIT BUDGETS (PRE-BINARY TARGETS)</div>\
<p class=\"muted\">Pre-binary targets from <code>README.md</code> compared against Electron ADE idle baselines (741–2,397 MiB).</p>\
<div class=\"budget-split\">\
<div class=\"ring-gauge\"><svg viewBox=\"0 0 100 100\" role=\"img\" aria-label=\"Target desktop memory under one quarter of Electron baseline\"><circle class=\"ring-track\" cx=\"50\" cy=\"50\" r=\"40\"/><circle class=\"ring-arc\" cx=\"50\" cy=\"50\" r=\"40\"/><text class=\"ring-val\" x=\"50\" y=\"49\" text-anchor=\"middle\">38x</text><text class=\"ring-sub\" x=\"50\" y=\"63\" text-anchor=\"middle\">floor target</text></svg></div>\
<div class=\"bar-list\">\
<div class=\"bar-row\"><span>srx-pty target (&lt;2%)</span><div class=\"bar-track\"><div class=\"bar-fill bar-fill--ok bar-w-3\"></div></div><span class=\"bar-num\">&lt;15 MiB</span></div>\
<div class=\"bar-row\"><span>srxd daemon (&lt;7%)</span><div class=\"bar-track\"><div class=\"bar-fill bar-fill--gold bar-w-9\"></div></div><span class=\"bar-num\">&lt;50 MiB</span></div>\
<div class=\"bar-row\"><span>srx-ui PSS (&le;24%)</span><div class=\"bar-track\"><div class=\"bar-fill bar-fill--info bar-w-24\"></div></div><span class=\"bar-num\">&le;180 MiB</span></div>\
<div class=\"bar-row\"><span>Electron ADE baseline</span><div class=\"bar-track\"><div class=\"bar-fill bar-fill--danger bar-w-100\"></div></div><span class=\"bar-num\">741–2,397 MiB</span></div>\
</div></div></div>\
<div class=\"card span-6\">\
<div class=\"eyebrow\">CLEAN-ROOM ECOSYSTEM AUDIT ({} TOOLS)</div>\
{verdict_svg}\
<div class=\"audit-rows\">\
<a class=\"audit-row\" href=\"{}\"><span class=\"audit-row-l\"><span class=\"legend-dot legend-dot--sup\"></span><span><strong>Supersede</strong> &mdash; Native Rust replacements</span></span><span class=\"audit-row-count\">{}</span></a>\
<a class=\"audit-row\" href=\"{}\"><span class=\"audit-row-l\"><span class=\"legend-dot legend-dot--fnd\"></span><span><strong>Foundation</strong> &mdash; Permissive crates &amp; open specs</span></span><span class=\"audit-row-count\">{}</span></a>\
<a class=\"audit-row\" href=\"{}\"><span class=\"audit-row-l\"><span class=\"legend-dot legend-dot--int\"></span><span><strong>Interop</strong> &mdash; Optional external targets</span></span><span class=\"audit-row-count\">{}</span></a>\
<a class=\"audit-row\" href=\"{}\"><span class=\"audit-row-l\"><span class=\"legend-dot legend-dot--dis\"></span><span><strong>Disqualified</strong> &mdash; Clean-room study only</span></span><span class=\"audit-row-count\">{}</span></a>\
<a class=\"audit-row\" href=\"{}\"><span class=\"audit-row-l\"><span class=\"legend-dot legend-dot--fnd\"></span><span><strong>Go-to-Market Strategy</strong> &mdash; {}/{} tools with 6 frameworks</span></span><span class=\"audit-row-count\">GTM {}</span></a>\
</div></div>\
</div>\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">VERIFIED RUNTIME CAPABILITIES</div><h2>Four Pillars Shipping on main</h2><p class=\"muted\">Run these commands locally from this repository with zero cloud accounts or Docker.</p></div></div>\
<div class=\"grid grid-2 reveal-item\">\
<div class=\"card\"><div class=\"eyebrow\">CONTAINMENT &amp; WRAPPER</div><h3>Offline Exposure Audit &amp; Wrapper</h3><p class=\"muted\"><code>srx scan</code> audits ambient keys, MCP configs, dotenv files, and sandbox state offline. <code>srx wrap -- &lt;cmd&gt;</code> runs any command or agent with ambient secrets stripped.</p></div>\
<div class=\"card\"><div class=\"eyebrow\">FINOPS &amp; REPRODUCIBILITY</div><h3>Offline ROI &amp; Reproducible Builds</h3><p class=\"muted\"><code>srx audit roi</code> emits locally signed offline FinOps audit receipts. <code>cargo xtask release verify-repro</code> checks signature-stripped cross-OS binary parity.</p></div>\
<div class=\"card\"><div class=\"eyebrow\">ORCHESTRATION &amp; UI</div><h3>Session Control, 3-Way Merge &amp; Zero-JS Forms</h3><p class=\"muted\"><code>srx sessions fork</code>, <code>interrupt</code>, and <code>cancel-inbox</code> pair with the GPUI 3-Way Merge conflict resolver and zero-JS SSR <code>srx-web</code> plugin forms.</p></div>\
<div class=\"card\"><div class=\"eyebrow\">ARTIFACTS &amp; PQC</div><h3>BEP 52 Inspection &amp; Cross-Track PQC</h3><p class=\"muted\"><code>srx blob</code> inspects content-verified <code>BEP 52</code> Magnet v2 / <code>HashRequest</code> artifacts offline. <code>cargo xtask pqc cross-track</code> verifies <code>ADR-0010</code> <code>ML-KEM-768 + X25519</code> parity.</p></div>\
</div>\
<div class=\"section-head\"><div><div class=\"eyebrow\">BUILD MATURITY LEDGER</div><h2>Built Today vs. Spec &amp; Planned Capabilities</h2></div><a class=\"btn\" href=\"{}\">Release Roadmap {}</a></div>\
<div class=\"table-scroll reveal-item\" tabindex=\"0\"><table><thead><tr><th>Capability</th><th>Status</th><th>Evidence / Target</th></tr></thead><tbody>\
<tr><td>Pure-Rust workspace crates</td><td><span class=\"status-pill status-pill--ok\">Built Today</span></td><td>{} workspace crates in <code>Cargo.toml</code> (<code>unsafe_code = &quot;forbid&quot;</code> default; audited FFI/<code>-sys</code> quarantine)</td></tr>\
<tr><td>Cedar policy gate &amp; baseline</td><td><span class=\"status-pill status-pill--ok\">Built Today</span></td><td><code>srx-policy</code> (<code>cedar-policy</code> v4) + verified <code>baseline.cedar</code> invariants</td></tr>\
<tr><td>OS containment adapters</td><td><span class=\"status-pill status-pill--ok\">Built Today</span></td><td><code>srx-sandbox</code> and <code>srx-sandbox-sys</code> (Linux Landlock/seccomp and macOS Seatbelt)</td></tr>\
<tr><td>Clean-room audit &amp; docs SSG</td><td><span class=\"status-pill status-pill--ok\">Built Today</span></td><td>{} tool dossiers, {} verified papers, {ledger_portal_desc}</td></tr>\
<tr><td>Tier 1 microVM sandbox</td><td><span class=\"status-pill status-pill--info\">Planned</span></td><td><code>v0.1.0</code> exit gate (Linux/macOS microVM driver)</td></tr>\
<tr><td>Signed multi-OS binaries</td><td><span class=\"status-pill status-pill--warn\">Pre-GA</span></td><td><code>v0.1.0</code> signed installers with <code>SHA256SUMS.sig</code></td></tr>\
<tr><td>Web workspace (<code>app.sharbh.dev</code>)</td><td><span class=\"status-pill status-pill--info\">Planned</span></td><td><code>v0.3.0</code> staged &mdash; Access-Gated (pure-Rust <code>srx-web</code> and blind E2EE relay)</td></tr>\
</tbody></table></div>\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">{} SYMMETRIC IPC &amp; BLIND-RELAY BUS</div><h2>Select or Hover Any Surface to Trace Its Conduit</h2></div><a class=\"btn\" href=\"{}\">Security Boundary {}</a></div>\
<div class=\"topo-wrap reveal-item\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-all\" checked>\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-cli\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-tui\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-gui\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-web\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-mob\">\
<input class=\"topo-radio\" type=\"radio\" name=\"topo-focus\" id=\"topo-tv\">\
<div class=\"topo-controls\" role=\"group\" aria-label=\"Highlight surface conduit\">\
<label class=\"topo-pill\" for=\"topo-all\">All</label>\
<label class=\"topo-pill\" for=\"topo-cli\">CLI</label>\
<label class=\"topo-pill\" for=\"topo-tui\">TUI</label>\
<label class=\"topo-pill\" for=\"topo-gui\">Desktop</label>\
<label class=\"topo-pill\" for=\"topo-web\">Web</label>\
<label class=\"topo-pill\" for=\"topo-mob\">Mobile</label>\
<label class=\"topo-pill\" for=\"topo-tv\">TV</label>\
</div>{}</div>\n\
</section>\n\
<section id=\"live-playground\" class=\"reveal-card\">\n\
<div class=\"reveal-item\">\
<div class=\"section-head\"><div><div class=\"eyebrow\">{} 10-SECOND CONCEPT DEMOS</div><h2>Inspect Cedar Policy, Compression, and Atomic /undo</h2><p class=\"muted\">Interactive pure-HTML/CSS walkthroughs — zero JavaScript, zero telemetry, zero external calls.</p></div><div class=\"btn-row\"><a class=\"btn btn-primary\" href=\"{}\">Attack vs. Contain {}</a><a class=\"btn\" href=\"{}\">All Drills {}</a></div></div>\
{}\
</div>\n\
</section>\n\
{nx_sections}\
<section id=\"parity-hub\" class=\"reveal-card\">\n\
<div class=\"card span-12 reveal-item\">\
<div class=\"section-head\"><div><div class=\"eyebrow\">PRODUCT &amp; PARITY HUB</div><h2>Full Feature Parity Across CLI, TUI, Desktop, Web, and Mobile</h2><p class=\"muted\">Inspect the 42-provider offline catalog, cross-surface workflows, 14-category settings schema, migration guides, and enterprise security posture.</p></div></div>\
<div class=\"btn-row\">{}</div></div>\n\
</section>\n\
<section class=\"reveal-card\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">SHARBH TRINITY &middot; 10% SECONDARY SECTION</div><h2>{}</h2><p class=\"muted\">{}</p></div><a class=\"btn\" href=\"{}\">Brand &amp; Tokens {}</a></div>\n\
<div class=\"trinity-90-10 reveal-item\">\n{trinity_cards_html}</div>\n\
</section>\n\
<section id=\"verify-locally\" class=\"reveal-card\">\n
<div class=\"card span-12 reveal-item px-fast\">\
<div class=\"section-head\"><div><div class=\"eyebrow\">VERIFY LOCALLY &amp; CONTRIBUTE</div><h2>Reproduce Checks on Your Own Machine</h2><p class=\"muted\">Clone the repository and run the policy tests and sandbox doctor with zero Node/npm toolchain.</p></div><a class=\"btn btn-primary\" href=\"https://github.com/SharbhDev/sharbh\" rel=\"noopener noreferrer\">GitHub Source {}</a></div>\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">git clone https://github.com/SharbhDev/sharbh.git &amp;&amp; cd sharbh</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">{}</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo run -p srx -- scan &amp;&amp; cargo run -p srx -- demo --json</span></span></code></pre></div>\
{verify_links}\n\
</div>\n\
</section>\n",
        resolver.asset("brand/mark.svg"),
        html_escape(&nar.positioning.headline),
        html_escape(&nar.positioning.subhead),
        html_escape(&primary_cta_href),
        icon("terminal"),
        html_escape(&active_cta.primary_label),
        html_escape(&secondary_cta_href),
        icon("zap"),
        html_escape(&active_cta.secondary_label),
        html_escape(&tertiary_cta_href),
        icon("book-open"),
        html_escape(&active_cta.tertiary_label),
        render_hero_contain_panel(resolver, data.contain_catalog.scenarios.len()),
        render_workspace_verify_panel(),
        render_hero_diff_triage_panel(),
        themed_svg_pair(
            resolver,
            "topology",
            "Sharbh srxd kernel and six native surfaces topology",
            880,
            410
        ),
        themed_svg_pair(
            resolver,
            "budgets",
            "Sharbh pre-binary target resource and prompt budgets",
            880,
            356
        ),
        data.workspace_crate_count,
        data.facts.dossiers.total,
        data.catalog.papers.len(),
        resolver.href(&format!("{}/", p.specs)),
        icon("arrow-right"),
        data.facts.dossiers.total,
        resolver.href("/tools/verdict/supersede/"),
        data.facts.dossiers.supersede,
        resolver.href("/tools/verdict/foundation/"),
        data.facts.dossiers.foundation,
        resolver.href("/tools/verdict/interop/"),
        data.facts.dossiers.interop,
        resolver.href("/tools/verdict/disqualified/"),
        data.facts.dossiers.disqualified,
        resolver.href("/docs/guides/gtm/"),
        data.six_framework_tool_count,
        data.tools.len(),
        icon("arrow-right"),
        resolver.href("/roadmap/"),
        icon("arrow-right"),
        data.workspace_crate_count,
        data.facts.dossiers.total,
        data.catalog.papers.len(),
        icon("cpu"),
        resolver.href("/surfaces/"),
        icon("arrow-right"),
        render_ipc_topology_svg(),
        icon("sparkles"),
        resolver.href("/contain/"),
        icon("arrow-right"),
        resolver.href("/learn/play/"),
        icon("arrow-right"),
        render_home_micro_playground(&|r| resolver.href(r)),
        render_parity_hub_buttons(resolver, &[("/investors/", "Investor Brief")]),
        html_escape(&nar.trinity.section_heading),
        html_escape(&nar.trinity.decoupling_note),
        resolver.href("/brand/"),
        icon("arrow-right"),
        icon("arrow-right"),
        html_escape(&nar.maturity.verify_command),
        nx_sections = render_sharbh_nx_sections(SiteTarget::Website, resolver),
    );
    insert("/", "Sharbh", &nar.positioning.tagline, &home);

    let docs_meta_html = page_shell_with_meta(
        &ctx,
        "/docs/",
        "Documentation Hub",
        "Read every Sharbh guide, spec, ADR, feature doc, and research brief in-site.",
        &render_docs_hub(SiteTarget::Website, data, &p, resolver),
        ShellMeta {
            og_image: Some("og/docs.png"),
            ..ShellMeta::default()
        },
    );
    insert(
        "/docs/search/",
        "Search Directory",
        "Zero-JavaScript cross-corpus directory across dossiers, ADRs, specs, guides, features, and verified papers.",
        &render_search_directory(SiteTarget::Website, data, &p, resolver, dossier_link_mode),
    );
    insert(
        &format!("{}/", p.guides),
        "Core Guides",
        "Core Sharbh guides.",
        &render_doc_index_table(
            SiteTarget::Website,
            "Core Architecture Guides",
            "Essential overview, architecture, renderer, roadmap, brand system, and rules.",
            &data.guide_docs,
            p.guides,
            resolver,
        ),
    );
    insert(
        &format!("{}/", p.principles),
        "Core Principles",
        "Normative Sharbh core principles.",
        &render_doc_index_table(
            SiteTarget::Website,
            "Core Principles",
            "Normative constitution across clean-room licensing, confinement, verification, and ergonomics.",
            &data.principles_docs,
            p.principles,
            resolver,
        ),
    );
    insert(
        &format!("{}/", p.specs),
        "Crate Specs",
        "Normative Rust crate specs.",
        &render_doc_index_table(
            SiteTarget::Website,
            "Normative Crate Specifications",
            "Security invariants, kernel design, protocol contracts, and surfaces.",
            &data.specs_docs,
            p.specs,
            resolver,
        ),
    );
    insert(
        &format!("{}/", p.adr),
        "ADRs",
        "Accepted Sharbh ADRs.",
        &render_doc_index_table(
            SiteTarget::Website,
            "Architecture Decision Records",
            "All accepted architectural decisions with rationale and trade-offs.",
            &data.adr_docs,
            p.adr,
            resolver,
        ),
    );
    let mut features_index = render_doc_index_table(
        SiteTarget::Website,
        "Feature Specifications",
        "Subsystem specs across terminal, editor, tokens, VCS, voice, and collab.",
        &data.feature_docs,
        p.features,
        resolver,
    );
    features_index.push_str(
        "<p class=\"muted\">Note: The generated unified specification archive lives on GitHub at \
<a href=\"https://github.com/SharbhDev/sharbh/blob/main/features/unified.md\" rel=\"noopener noreferrer\"><code>features/unified.md</code></a>.</p>\n",
    );
    insert(
        &format!("{}/", p.features),
        "Feature Specs",
        "Sharbh feature specs.",
        &features_index,
    );
    insert(
        &format!("{}/", p.research),
        "Research Briefs",
        "Verified academic paper catalog and full in-site domain briefs.",
        &render_research_index(data, &p, resolver),
    );
    static_files.insert(
        format!("{}/references.bib", p.research.trim_start_matches('/')),
        build_references_bib(data),
    );

    let href_fn = |r: &str| resolver.href(r);

    let surfaces_body = format!(
        "<h1>Six Native Surfaces and Security Boundary</h1>\n\
<p class=\"lead\">Every surface speaks to user-owned <code>srxd</code> over typed IPC. Unauthenticated static websites never connect to <code>srxd</code> or mount <code>/r/</code>.</p>\n\
<div class=\"topo-wrap\">{}</div>\n\
<p class=\"muted topo-scroll-hint\">Scroll horizontally to trace all six surface conduits.</p>\n\
<div class=\"btn-row\"><a class=\"btn btn-primary\" href=\"{}\">Read Surfaces Spec {}</a> <a class=\"btn\" href=\"{}\">ORCA Migration {}</a> <a class=\"btn\" href=\"{}\">VS Code &amp; RSCode Migration {}</a></div>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Surface</th><th>Transport</th><th>Isolation</th></tr></thead><tbody>\n\
<tr><td>CLI and TUI</td><td>Local UDS / Named Pipe</td><td>OS user boundary</td></tr>\n\
<tr><td>Desktop GUI</td><td>Local IPC</td><td>Sandbox Tier 1–3</td></tr>\n\
<tr><td>Web (<code>app.sharbh.dev</code> &mdash; <code>v0.3.0</code> staged &mdash; Access-Gated)</td><td>Pure-Rust <code>srx-web</code> via Zero Trust Tunnel (blind relay in v0.3.0)</td><td>Isolated origin, same-origin CSRF, zero stored secrets</td></tr>\n\
<tr><td>Mobile and Tablet</td><td>iroh QUIC / blind relay</td><td>Single-use QR pairing</td></tr>\n\
<tr><td>TV Kiosk</td><td>Read-only LAN stream</td><td>Zero write authority</td></tr>\n\
</tbody></table></div>\n\
<section class=\"card card-spacer\"><h2>Product &amp; Parity Hub</h2>\
<div class=\"btn-row\">{}</div></section>\n",
        render_ipc_topology_svg(),
        resolver.href(&format!("{}/surfaces/", p.specs)),
        icon("arrow-right"),
        resolver.href("/migrate/orca/"),
        icon("arrow-right"),
        resolver.href("/migrate/vscode/"),
        icon("arrow-right"),
        render_parity_hub_buttons(resolver, &[]),
    );
    insert(
        "/surfaces/",
        "Surfaces",
        "Sharbh six native surfaces and srxd isolation boundary.",
        &surfaces_body,
    );

    let models_body = format!(
        "<h1>42-Provider &amp; Model Directory</h1>\n\
<p class=\"lead\">Use one offline curated catalog across CLI, TUI, Desktop, Web, and Mobile. Credentials live in OS keyrings only (zero plaintext SQLite secrets).</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Provider ID</th><th>Category</th><th>Capabilities</th></tr></thead><tbody>\
<tr><td><code>anthropic</code></td><td>Cloud Frontier</td><td>tools, vision, reasoning</td></tr>\
<tr><td><code>openai</code></td><td>Cloud Frontier</td><td>tools, vision, reasoning</td></tr>\
<tr><td><code>google</code></td><td>Cloud Frontier</td><td>tools, vision, reasoning</td></tr>\
<tr><td><code>google-vertex</code></td><td>Enterprise Cloud</td><td>tools, vision, iam</td></tr>\
<tr><td><code>xai</code></td><td>Cloud Frontier</td><td>tools, reasoning</td></tr>\
<tr><td><code>deepseek</code></td><td>Cloud Frontier</td><td>tools, reasoning</td></tr>\
<tr><td><code>mistral</code></td><td>Cloud Frontier</td><td>tools, vision</td></tr>\
<tr><td><code>qwen</code></td><td>Cloud Frontier</td><td>tools, reasoning</td></tr>\
<tr><td><code>meta-llama</code></td><td>Cloud Frontier</td><td>tools</td></tr>\
<tr><td><code>amazon-bedrock</code></td><td>Enterprise Cloud</td><td>tools, vision, iam</td></tr>\
<tr><td><code>azure-openai</code></td><td>Enterprise Cloud</td><td>tools, vision, iam</td></tr>\
<tr><td><code>azure-ai-foundry</code></td><td>Enterprise Cloud</td><td>tools, iam</td></tr>\
<tr><td><code>cohere</code></td><td>Cloud Frontier</td><td>tools, rag</td></tr>\
<tr><td><code>groq</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>cerebras</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>verda</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>fireworks</code></td><td>Fast Inference</td><td>tools, vision</td></tr>\
<tr><td><code>together</code></td><td>Fast Inference</td><td>tools, vision</td></tr>\
<tr><td><code>openrouter</code></td><td>Router</td><td>tools, vision, reasoning</td></tr>\
<tr><td><code>perplexity</code></td><td>Search</td><td>web, reasoning</td></tr>\
<tr><td><code>nvidia-nim</code></td><td>Enterprise Cloud</td><td>tools, vision</td></tr>\
<tr><td><code>huggingface</code></td><td>Router</td><td>tools</td></tr>\
<tr><td><code>replicate</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>deepinfra</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>sambanova</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>hyperbolic</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>nebius</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>chutes</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>baseten</code></td><td>Enterprise Cloud</td><td>tools</td></tr>\
<tr><td><code>novita</code></td><td>Fast Inference</td><td>tools</td></tr>\
<tr><td><code>moonshot</code></td><td>Cloud Frontier</td><td>tools, reasoning</td></tr>\
<tr><td><code>zhipu</code></td><td>Cloud Frontier</td><td>tools, vision</td></tr>\
<tr><td><code>minimax</code></td><td>Cloud Frontier</td><td>tools, reasoning</td></tr>\
<tr><td><code>yi</code></td><td>Cloud Frontier</td><td>tools</td></tr>\
<tr><td><code>ollama</code></td><td>Local Airgap</td><td>tools, airgap</td></tr>\
<tr><td><code>llama-cpp</code></td><td>Local Airgap</td><td>tools, airgap</td></tr>\
<tr><td><code>mlx-lm</code></td><td>Local Airgap</td><td>tools, airgap</td></tr>\
<tr><td><code>lm-studio</code></td><td>Local Airgap</td><td>tools, airgap</td></tr>\
<tr><td><code>vllm</code></td><td>Local Airgap</td><td>tools, airgap</td></tr>\
<tr><td><code>opencode-zen</code></td><td>Router</td><td>tools, vision, reasoning</td></tr>\
<tr><td><code>opencode-go</code></td><td>Router</td><td>tools, reasoning</td></tr>\
<tr><td><code>gateway</code></td><td>Router</td><td>tools, policy-gated</td></tr>\
</tbody></table></div>\n\
<p><a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Config {}</a></p>\n",
        resolver.href("/workflows/"),
        icon("arrow-right"),
        resolver.href("/config/"),
        icon("arrow-right"),
    );
    insert(
        "/models/",
        "Models & Providers",
        "Curated 42-provider offline catalog across cloud, router, enterprise, and airgap local runtimes.",
        &models_body,
    );

    let workflows_body = format!(
        "<h1>Multi-Surface Workflows</h1>\n\
<p class=\"lead\">Every core OpenCode, Desktop, and Mobile workflow ships in pure Rust across Desktop, Web, iOS, Android, TUI, and CLI.</p>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>Durable Steer &amp; Queue Inbox</h3><p>Submit prompts as <code>steer</code> at the next safe tool boundary or <code>queue</code> sequentially when idle.</p></article>\n\
<article class=\"card\"><h3>Read-Only <code>/btw</code> Sidecar</h3><p>Ask isolated side questions without changing conversation history or tool projections.</p></article>\n\
<article class=\"card\"><h3>Two-Phase Shadow-Git Revert</h3><p>Run <code>stage</code> to preview rollback, <code>clear</code> to cancel, or <code>commit</code> to finalize truncation.</p></article>\n\
<article class=\"card\"><h3>Background 20% Compaction</h3><p>Summarize older turns automatically with a configurable buffer while keeping recent context warm.</p></article>\n\
<article class=\"card\"><h3>Cross-Surface Pin Sync</h3><p>Reorder pinned sessions once and sync identical order across Desktop, Web, TUI, iOS, and Android.</p></article>\n\
<article class=\"card\"><h3>Hash-Anchored Diff Comments</h3><p>Attach line-range review notes bound to content digests across Desktop, Web, and Mobile.</p></article>\n\
<article class=\"card\"><h3>Multi-Machine Switcher</h3><p>Switch cleanly between local <code>srxd</code>, SSH, WSL, and Iroh P2P remote hosts.</p></article>\n\
<article class=\"card\"><h3>Biometric Mobile Approvals &amp; Voice Gate</h3><p>Approve Tier-3 actions with P-256 hardware assertions. Destructive voice phrases always pause for confirmation.</p></article>\n\
<article class=\"card\"><h3>Multi-Agent Thread Hub (T3 Code Parity)</h3><p>Run <code>srx up --yes</code>, swap providers mid-thread, steer or queue prompts, save guarded turn checkpoints, hand off with secret scrubbing, and draft offline PRs across Desktop, TUI, Web, iOS, and Android.</p></article>\n\
</div>\n\
<div class=\"btn-row\">{}</div>\n",
        render_parity_hub_buttons(resolver, &[("/downloads/", "Downloads")]),
    );
    insert(
        "/workflows/",
        "Workflows",
        "Durable inbox, /btw sidecar, two-phase revert, pin sync, diff comments, machines, and voice.",
        &workflows_body,
    );

    let config_body = format!(
        "<h1>Settings, Config &amp; DX Reference</h1>\n\
<p class=\"lead\">One 14-category settings model governs Desktop, Web, TUI, and Mobile with tighten-only policy precedence.</p>\n\
<h2>14 Settings Categories</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Category</th><th>Scope</th></tr></thead><tbody>\
<tr><td><strong>General</strong></td><td>Locale, startup mode, and safe workspace defaults.</td></tr>\
<tr><td><strong>Appearance</strong></td><td>11 Trinity families, 36 JSON themes, CVD-safe mode, and compact layout.</td></tr>\
<tr><td><strong>Providers</strong></td><td>42 offline providers with <code>keychain://</code> credential references.</td></tr>\
<tr><td><strong>Models</strong></td><td>Favorites, recents, reasoning effort, and 20% compaction buffer.</td></tr>\
<tr><td><strong>Agents</strong></td><td><code>Build</code>, <code>Plan</code>, <code>General</code>, and <code>Explore</code> modes.</td></tr>\
<tr><td><strong>Permissions</strong></td><td>Ordered <code>allow</code> / <code>ask</code> / <code>deny</code> rules plus Cedar hierarchy.</td></tr>\
<tr><td><strong>Timeline</strong></td><td>Reversible two-phase revert with undo/redo stack, thinking blocks, and tool metadata visibility.</td></tr>\
<tr><td><strong>Shortcuts</strong></td><td><code>Mod+Enter</code> send, CUA/Vim/Helix keymaps, and full slash command tab-completion.</td></tr>\
<tr><td><strong>Servers</strong></td><td>Local <code>srxd</code> plus SSH, WSL, and Iroh remote machines.</td></tr>\
<tr><td><strong>Worktrees</strong></td><td>2 MiB shadow-Git snapshot cap and Git 3.0 ChangeId provenance.</td></tr>\
<tr><td><strong>MCP</strong></td><td>StreamableHTTP and stdio MCP servers plus WASI 0.3 plugin slots.</td></tr>\
<tr><td><strong>Notifications</strong></td><td>Desktop alerts, E2EE push boxes, and local voice safety gate.</td></tr>\
<tr><td><strong>Secrets</strong></td><td>OS keyring only; zero plaintext SQLite secrets or browser storage.</td></tr>\
<tr><td><strong>About</strong></td><td>Version, automated test suites, and privacy-safe offline diagnostics.</td></tr>\
<tr><td><strong>T3 Code Control Plane</strong></td><td>Loopback port <code>3773</code>, <code>SRX_PORT_OFFSET</code>, fail-closed <code>t3.json</code> hooks, <code>require_approval_for_new_devices</code>, <code>default_thread_provider</code>, and <code>default_prompt_delivery</code>.</td></tr>\
</tbody></table></div>\n\
<h2>16 Slash Commands &amp; T3 Code Thread Hub Commands</h2>\n\
<p class=\"prose\"><code>/new</code> <code>/compact</code> <code>/undo</code> <code>/redo</code> <code>/btw</code> <code>/models</code> <code>/agent</code> <code>/themes</code> <code>/sessions</code> <code>/pins</code> <code>/review</code> <code>/machines</code> <code>/pair</code> <code>/voice</code> <code>/settings</code> <code>/export</code> <code>/thread</code> <code>/model</code> <code>/handoff</code> <code>/checkpoint</code> <code>/checkpoints</code> <code>/queue</code> <code>/revert</code> <code>/commit</code> <code>/push</code> <code>/pr</code> <code>/connect</code></p>\n\
<h2>Parity CLI Commands</h2>\n\
<p class=\"prose\"><code>srx pins</code> &middot; <code>srx diff-comments</code> &middot; <code>srx voice check</code> &middot; <code>srx settings catalog</code> &middot; <code>srx import-opencode</code> &middot; <code>srx sessions fork</code> &middot; <code>srx sessions interrupt</code> &middot; <code>srx sessions cancel-inbox</code> &middot; <code>srx up</code> &middot; <code>srx serve</code> &middot; <code>srx status</code> &middot; <code>srx connect --qr</code> &middot; <code>srx thread inspect</code> &middot; <code>srx thread steer</code> &middot; <code>srx import-t3</code> &middot; <code>srx settings set</code></p>\n\
<h2>Native IDE CLI Commands</h2>\n\
<p class=\"prose\">Inspect and manage <a href=\"{}\">Native IDE &amp; RSCode Parity</a> settings with <code>srx ide status</code>, <code>srx ide import-vscode</code>, <code>srx ide tasks list|plan</code>, <code>srx ide settings</code>, <code>srx ide keybindings</code>, <code>srx ide profiles</code>, <code>srx ide trust</code>, and <code>srx ide i18n</code>.</p>\n\
<h2>Static JSON Schemas</h2>\n\
<p class=\"prose\"><a href=\"{}\"><code>/schema/sharbh.json</code></a> &middot; <a href=\"{}\"><code>/schema/cli.json</code></a> &middot; <a href=\"{}\"><code>/schema/ide.json</code></a> &middot; <a href=\"{}\"><code>/schema/t3code.json</code></a> &middot; <a href=\"{}\"><code>/schema/antigravity-settings.json</code></a> &middot; <a href=\"{}\"><code>/schema/customizations.json</code></a> &middot; <a href=\"{}\"><code>/schema/hooks.json</code></a></p>\n",
        resolver.href("/ide/"),
        resolver.href("/schema/sharbh.json"),
        resolver.href("/schema/cli.json"),
        resolver.href("/schema/ide.json"),
        resolver.href("/schema/t3code.json"),
        resolver.href("/schema/antigravity-settings.json"),
        resolver.href("/schema/customizations.json"),
        resolver.href("/schema/hooks.json"),
    );
    insert(
        "/config/",
        "Settings & Config",
        "All 14 settings categories, 16 slash commands, keymaps, themes, and JSON schemas.",
        &config_body,
    );

    let migrate_body = format!(
        "<h1>Migrate from OpenCode, Desktop &amp; Mobile</h1>\n\
<p class=\"lead\">Keep your workflows while moving from TypeScript/Bun and multi-lockfile stacks to one pure-Rust runtime.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>OpenCode Stack</th><th>Sharbh Pure Rust</th></tr></thead><tbody>\
<tr><td>Core Server</td><td>TypeScript / Bun daemon</td><td><code>srxd</code> (<code>&lt;50 MB</code> idle RSS target)</td></tr>\
<tr><td>Desktop Shell</td><td>76-crate Rune stack (zero automated tests)</td><td><code>srx-ui</code> (full unit, E2E, and hardening tests)</td></tr>\
<tr><td>Web UI</td><td>wasm32 shell with browser storage</td><td><code>srx-web</code> (<code>0 B JS</code> SSR, zero browser storage, strict CSP)</td></tr>\
<tr><td>Mobile Core</td><td>Separate Swift and Kotlin parsers</td><td>Frozen 8-symbol <code>libsrx_mobile</code> C-ABI (<code>postcard</code>)</td></tr>\
<tr><td>Remote Tunnel</td><td>Plaintext XDG PEMs + CT-log leaks</td><td>OS keyring Ed25519 NodeID + Iroh QUIC P2P</td></tr>\
<tr><td>Push Relay</td><td>Cloudflare Workers / Bun lock-in</td><td>Pure-Rust E2EE ChaCha20-Poly1305 push boxes</td></tr>\
<tr><td>Policy Engine</td><td>Prompt rules (unsandboxed plugins)</td><td>cvc5-checked Cedar + Landlock / microVM</td></tr>\
<tr><td>Migration Bridge</td><td><code>opencode acp</code></td><td>Optional BYO-subscription ACP interop</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Preview JSONC configs and custom agents safely: <code>srx import-opencode</code> (dry-run by default; add <code>--apply</code> to write <code>.srx/opencode-import.yaml</code>).</li>\
<li>Register provider credentials via OS keyring refs: <code>srx auth login openai --keyring-ref keychain://openai/default</code>.</li>\
<li>Verify cross-surface parity commands: <code>srx pins list</code>, <code>srx diff-comments list</code>, <code>srx voice check &quot;status&quot;</code>, <code>srx settings catalog</code>, <code>srx sessions fork</code>, <code>srx sessions interrupt</code>, and <code>srx sessions cancel-inbox</code>.</li>\
<li>Use TUI session controls with full tab-completion: <code>/fork</code>, <code>/stats</code>, <code>/move</code>, <code>/delete</code>, <code>/import</code>, <code>/cancel-inbox</code>, <code>/stage-revert</code>, <code>/clear-revert</code>, <code>/commit-revert</code>, <code>/undo</code>, <code>/redo</code>, and live <code>/diff-comments</code>.</li>\
<li>Use Desktop session search, timeline find, inline diff-comment resolve/reopen toggles, and live mobile Pair QR generation.</li>\
<li>Manage multi-host mobile profiles, inspect fork lineage, filter by repository, and switch or log out OS-keychain references (<code>keychain://...</code>) across Desktop, Web, iOS, and Android.</li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Enterprise Security {}</a> <a class=\"btn\" href=\"{}\">Model Catalog {}</a></p>\n",
        resolver.href("/enterprise/"),
        icon("arrow-right"),
        resolver.href("/models/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/opencode/",
        "OpenCode Migration",
        "Side-by-side parity and security upgrade guide from OpenCode, Desktop, and Mobile to Sharbh.",
        &migrate_body,
    );

    let migrate_t3_body = format!(
        "<h1>Migrate from T3 Code (t3.codes)</h1>\n\
<p class=\"lead\">Keep your multi-agent Thread Hub workflows while moving from Electron and Node.js to pure Rust under <code>Apache-2.0</code>.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>T3 Code Stack</th><th>Sharbh Pure Rust (Checkpoint 0J)</th></tr></thead><tbody>\
<tr><td>Runtime &amp; Shell</td><td>Electron + Chromium + Node.js (<code>t3</code>)</td><td>Native GPUI desktop, Ratatui SSH TUI, <code>0 B JS</code> web, iOS, and Android</td></tr>\
<tr><td>Lifecycle CLI</td><td><code>t3 up</code>, <code>serve</code>, <code>status</code>, <code>connect</code></td><td><code>srx up --yes</code>, <code>serve</code>, <code>status</code>, <code>connect --qr</code>, <code>thread inspect</code>, <code>thread steer</code></td></tr>\
<tr><td>Env Overrides</td><td><code>T3CODE_PORT=3773</code>, <code>HOST</code>, <code>OFFSET</code>, <code>DEV_INSTANCE</code></td><td><code>SRX_PORT=3773</code>, <code>SRX_HOST</code>, <code>SRX_PORT_OFFSET</code>, <code>SRX_INSTANCE</code></td></tr>\
<tr><td>Repo Config</td><td>Unsandboxed <code>t3.json</code> lifecycle hooks</td><td>Fail-closed <code>srx import-t3 t3.json</code> (hooks blocked on untrusted repos)</td></tr>\
<tr><td>Remote Pairing</td><td>Hosted <code>T3 Connect</code> relay</td><td><code>AirgapLocal</code> default plus opt-in self-hosted <code>srx-relay</code> and mandatory device approval</td></tr>\
<tr><td>License</td><td><code>MIT</code></td><td>Clean-room <code>Apache-2.0</code> core (<code>ADR-0019</code>)</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Preview your repo config safely: <code>srx import-t3 t3.json</code></li>\
<li>Start the loopback control plane: <code>srx up --yes --no-browser</code></li>\
<li>Inspect health, threads, and hints: <code>srx status</code></li>\
<li>Issue a pairing card and approve explicitly: <code>srx connect --qr</code> then <code>srx pair approve &lt;device_id&gt;</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">T3 Code Guide {}</a> <a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Schema {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/docs/guides/t3code/"),
        icon("arrow-right"),
        resolver.href("/workflows/"),
        icon("arrow-right"),
        resolver.href("/config/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/t3code/",
        "T3 Code Migration",
        "Side-by-side parity, CLI mapping, fail-closed import, and security upgrade guide from T3 Code to Sharbh.",
        &migrate_t3_body,
    );

    let antigravity_body = format!(
        "<h1>Antigravity ADE, IDE, CLI, Web &amp; Mobile Parity</h1>\n\
<p class=\"lead\">Sharbh implements the full Antigravity experience in pure Rust across Desktop, Web, iOS, Android, TUI, and CLI under <code>Apache-2.0</code>.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Capability</th><th>Desktop (GPUI)</th><th>Web (0 B JS SSR)</th><th>Mobile (iOS/Android)</th><th>TUI / CLI</th></tr></thead><tbody>\
<tr><td><strong>Auxiliary Pane</strong></td><td>Subagents, Schedules, Artifacts, Diffs, Terminals</td><td>Subagents &amp; Schedules forms</td><td>ADE tab segmented views</td><td><code>/aux</code> overlay, <code>srx agents</code></td></tr>\
<tr><td><strong>12 Slash Workflows</strong></td><td><code>/plan</code>..<code>/ask</code> cards &amp; typeahead</td><td>Workflow launcher form</td><td>12 workflow chips</td><td><code>srx workflows list|run</code></td></tr>\
<tr><td><strong>5-Category @ Mentions</strong></td><td><code>@file</code>, <code>@conv:</code>, <code>@term:</code>, <code>@rule:</code>, <code>@mcp:</code></td><td>Context reference input</td><td>Chat context chips</td><td>TUI <code>@</code> picker</td></tr>\
<tr><td><strong>Interactive AskQuestion</strong></td><td>Single &amp; multi-select card</td><td>Inline decision panel</td><td>Decision card model</td><td>TUI AskQuestion overlay</td></tr>\
<tr><td><strong>IDE Modalities</strong></td><td>Tab, Supercomplete, Jump, Import, <code>Cmd+I</code>, Code Lenses, Auto-Fix</td><td>Syntax view &amp; diff review</td><td>Hash-anchored diff comments</td><td><code>srx acp</code> protocol</td></tr>\
<tr><td><strong>Isolated Browser</strong></td><td><code>srx-webview</code> worker with <code>@eN</code> refs</td><td>Navigate &amp; Snapshot forms</td><td>Vault-blocked navigate &amp; snapshot</td><td><code>srx browser</code></td></tr>\
<tr><td><strong>Settings &amp; Usage</strong></td><td>Global/Project scope, allowlists, usage card</td><td>Persisted ADE settings form</td><td>Tighten-only settings &amp; usage</td><td><code>srx settings show|set</code></td></tr>\
</tbody></table></div>\n\
<p><a class=\"btn\" href=\"{}\">Migrate from Antigravity {}</a> <a class=\"btn\" href=\"{}\">Customizations Guide {}</a> <a class=\"btn\" href=\"{}\">Workflows {}</a></p>\n",
        resolver.href("/migrate/antigravity/"),
        icon("arrow-right"),
        resolver.href("/customizations/"),
        icon("arrow-right"),
        resolver.href("/workflows/"),
        icon("arrow-right"),
    );
    insert(
        "/antigravity/",
        "Antigravity Parity",
        "Complete pure-Rust parity matrix across Desktop, Web, Mobile, TUI, and CLI.",
        &antigravity_body,
    );

    let migrate_ag_body = format!(
        "<h1>Migrate from Google Antigravity</h1>\n\
<p class=\"lead\">Keep your rules, skills, plugins, hooks, MCP configs, and workflows while replacing Electron and VS Code stacks with pure Rust.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>Antigravity Stack</th><th>Sharbh Pure Rust</th></tr></thead><tbody>\
<tr><td>Desktop Runtime</td><td>Electron App 2.0 + Chromium</td><td>Native GPUI (<code>srx-ui</code>, zero <code>libwebkit</code>)</td></tr>\
<tr><td>Daemon</td><td>Node/Python background host</td><td><code>srxd</code> (<code>&lt;50 MB</code> idle RSS target)</td></tr>\
<tr><td>CLI</td><td><code>agy</code></td><td><code>srx</code> (<code>srx import-antigravity</code>, <code>srx workflows</code>, <code>srx settings</code>)</td></tr>\
<tr><td>Browser Worker</td><td>Bundled Chromium</td><td>Out-of-process <code>srx-webview</code> (vault domains blocked)</td></tr>\
<tr><td>Customizations</td><td><code>.agents/</code>, <code>GEMINI.md</code>, <code>mcp_config.json</code></td><td>Native discovery with canonical deduplication</td></tr>\
<tr><td>Untrusted Repos</td><td>Manual review</td><td>Fail-closed tighten-only policy clamping</td></tr>\
</tbody></table></div>\n\
<h2>Quick Import Steps</h2>\n\
<ol class=\"prose\">\
<li>Preview your existing config safely: <code>srx import-antigravity --workspace .</code></li>\
<li>Apply mapped settings to <code>srxd</code>: <code>srx import-antigravity --workspace . --apply</code></li>\
<li>List all 12 built-in workflows: <code>srx workflows list</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Antigravity Parity {}</a> <a class=\"btn\" href=\"{}\">Customizations {}</a></p>\n",
        resolver.href("/antigravity/"),
        icon("arrow-right"),
        resolver.href("/customizations/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/antigravity/",
        "Antigravity Migration",
        "Pure-Rust migration guide from Google Antigravity App, IDE, and agy CLI to Sharbh.",
        &migrate_ag_body,
    );

    let customizations_body = format!(
        "<h1>Customizations: Rules, Skills, Plugins, Hooks &amp; MCP</h1>\n\
<p class=\"lead\">One canonical 5-tier discovery hierarchy governs every surface with progressive disclosure and zero symlink traversal.</p>\n\
<h2>5-Tier Loading Precedence</h2>\n\
<ol class=\"prose\">\
<li><strong>Workspace Project</strong>: <code>.agents/</code> (and <code>.agent/</code>, <code>_agents/</code>, <code>_agent/</code>), <code>AGENTS.md</code>, <code>GEMINI.md</code>.</li>\
<li><strong>Declared Workspace Configs</strong>: <code>rules.json</code>, <code>skills.json</code>, <code>plugins.json</code>.</li>\
<li><strong>Global Discovery</strong>: <code>~/.srx/</code> and <code>~/.gemini/config/</code>.</li>\
<li><strong>Built-In Skills</strong>: Default workflows mounted by name.</li>\
<li><strong>Global Declared Configs</strong>: Explicit machine-local manifests.</li>\
</ol>\n\
<h2>Trigger Modes &amp; Lifecycle Hooks</h2>\n\
<p class=\"prose\">Rules support <code>always_on</code>, <code>model_decision</code>, <code>glob</code>, and <code>manual</code> triggers. Hooks in <code>hooks.yaml</code> or <code>hooks.json</code> register <code>PreToolUse</code>, <code>PostToolUse</code>, <code>SessionStart</code>, <code>SessionEnd</code>, <code>Stop</code>, <code>UserPromptSubmit</code>, and <code>PreCompact</code> events. All <code>/learn</code> writes require SHA-256 digest confirmation.</p>\n\
<h2>JSON Schemas</h2>\n\
<p class=\"prose\"><a href=\"{}\"><code>/schema/antigravity-settings.json</code></a> &middot; <a href=\"{}\"><code>/schema/customizations.json</code></a> &middot; <a href=\"{}\"><code>/schema/hooks.json</code></a></p>\n",
        resolver.href("/schema/antigravity-settings.json"),
        resolver.href("/schema/customizations.json"),
        resolver.href("/schema/hooks.json"),
    );
    insert(
        "/customizations/",
        "Customizations",
        "Rules, skills, plugins, lifecycle hooks, sidecars, MCP servers, and digest-confirmed /learn.",
        &customizations_body,
    );

    let migrate_orca_body = format!(
        "<h1>Migrate from ORCA</h1>\n\
<p class=\"lead\">Keep multi-worktree orchestration, terminals, browser previews, and mobile control while moving to pure Rust under <code>Apache-2.0</code>.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>ORCA Stack</th><th>Sharbh Pure Rust</th></tr></thead><tbody>\
<tr><td>Runtime &amp; Shell</td><td>Electron + Chromium + Node.js desktop wrapper</td><td>Native GPUI desktop, Ratatui TUI, <code>0 B JS</code> web, iOS, Android, TV, and CLI</td></tr>\
<tr><td>Worktrees &amp; PTYs</td><td>Worktree panes and terminal deck</td><td>Worktree DAG, multi-PTY <code>alacritty_terminal</code> deck, drag-resize splits, and session fork</td></tr>\
<tr><td>Browser &amp; Preview</td><td>Embedded webview inside main shell</td><td>Isolated <code>srx-webview</code> worker with <code>@eN</code> accessibility refs and zero cookies</td></tr>\
<tr><td>Mobile Companion</td><td>Hosted companion sync path</td><td>Unified <code>srx-mobile</code> core, single-use QR pairing, biometric Tier-3 approvals, and <code>AirgapLocal</code> default</td></tr>\
<tr><td>Policy &amp; License</td><td>External runtime permissions</td><td>cvc5-verified Cedar fail-closed policy and clean-room <code>Apache-2.0</code> core (<code>ADR-0019</code>)</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Start the loopback control plane: <code>srx up --yes --no-browser</code></li>\
<li>Create an isolated worktree and session: <code>srx worktree create feat/demo</code></li>\
<li>Open the origin-isolated web console: <code>srx web serve --bind 127.0.0.1:8443</code></li>\
<li>Pair mobile or tablet with explicit approval: <code>srx connect --qr</code> then <code>srx pair approve &lt;device_id&gt;</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Surfaces {}</a> <a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Config {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/surfaces/"),
        icon("arrow-right"),
        resolver.href("/workflows/"),
        icon("arrow-right"),
        resolver.href("/config/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/orca/",
        "ORCA Migration",
        "Side-by-side parity guide for moving ORCA worktree, terminal, browser, and mobile workflows to pure-Rust Sharbh.",
        &migrate_orca_body,
    );

    let migrate_vscode_body = format!(
        "<h1>Migrate from VS Code &amp; RSCode</h1>\n\
<p class=\"lead\">Bring familiar editor ergonomics, QuickAccess navigation, debugging, and task workflows into a pure-Rust workbench.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>VS Code / Cursor / Zed</th><th>Sharbh Pure Rust (RSCode Parity)</th></tr></thead><tbody>\
<tr><td>Editor Core</td><td>Electron DOM or custom GPU buffer</td><td>Pure-Rust rope buffer (<code>srx-editor</code>), multi-cursor, CUA/Vim/Helix keymaps, and Zen Mode</td></tr>\
<tr><td>QuickAccess Palette</td><td><code>&gt;</code>, <code>@</code>, <code>:</code> modal launcher</td><td><code>&gt;</code> commands, <code>@</code> symbols, <code>:</code> line jump, plus <code>debug</code>, <code>ext</code>, <code>term</code>, and <code>view</code> filters</td></tr>\
<tr><td>IDE Subsystems</td><td>Integrated terminal, DAP, tests, notebooks, SCM</td><td>Bottom drawer tabs, DAP breakpoints, Test Explorer, Notebooks, preview switcher, and SCM graph</td></tr>\
<tr><td>Config &amp; Task Import</td><td><code>settings.json</code> and <code>tasks.json</code></td><td>Fail-closed JSONC importers; <code>folderOpen</code> auto-run is denied on untrusted repos</td></tr>\
<tr><td>Extensions &amp; Security</td><td>Unsandboxed JS extension host</td><td>Signed WASI 0.3 plugins, validated <code>UiSlotTree</code> slots, and <code>Apache-2.0</code> core</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Verify local tooling and plugin health: <code>srx doctor</code></li>\
<li>Import workspace settings safely in restricted mode: <code>srx ide import-vscode</code></li>\
<li>Install signed WASI extensions from the verified catalog: <code>srx plugin install &lt;ref&gt;</code></li>\
<li>Resolve the native GPUI workbench surface: <code>srx surface --ui</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Config {}</a> <a class=\"btn\" href=\"{}\">Enterprise Security {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/workflows/"),
        icon("arrow-right"),
        resolver.href("/config/"),
        icon("arrow-right"),
        resolver.href("/enterprise/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/vscode/",
        "VS Code & RSCode Migration",
        "Side-by-side parity guide for moving VS Code, Cursor, and Zed IDE workflows to pure-Rust Sharbh.",
        &migrate_vscode_body,
    );

    insert(
        "/ide/",
        "Native IDE & RSCode Parity",
        "Complete clean-room pure-Rust IDE parity with RSCode across views, workflows, UX, DX, settings, and six surfaces.",
        &render_ide_parity_body(resolver, SiteTarget::Website, &p),
    );

    insert(
        "/editor/",
        "Native Editor Parity",
        "Sublime-grade pure-Rust editor parity across desktop, SSH TUI, web, mobile, CLI, and TV kiosk.",
        &crate::pages::render_editor_page(resolver),
    );

    insert(
        "/migrate/sublime/",
        "Migrate from Sublime Text",
        "Passive keymap, project, and macro migration from Sublime Text to pure-Rust Sharbh.",
        &crate::pages::render_migrate_sublime_page(resolver),
    );

    let enterprise_body = format!(
        "<h1>Enterprise Security &amp; Governance</h1>\n\
<p class=\"lead\">Enforce fail-closed rules across every agent, tool, MCP server, and companion device.</p>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>Managed Policy Hierarchy</h3><p>Evaluate tighten-only rules across <code>repo -&gt; user -&gt; org</code> with cvc5-verified Cedar policies.</p></article>\n\
<article class=\"card\"><h3>OS Confinement</h3><p>Isolate untrusted commands and WASI 0.3 plugins inside Landlock, namespaces, or microVMs.</p></article>\n\
<article class=\"card\"><h3>OS Keyring Secret Injection</h3><p>Block raw API keys in SQLite. Reference credentials strictly via <code>keychain://</code> pointers.</p></article>\n\
<article class=\"card\"><h3>Air-Gapped Local Weights</h3><p>Default to <code>AirgapLocal</code> egress with local <code>ollama</code>, <code>llama-cpp</code>, <code>mlx-lm</code>, <code>lm-studio</code>, and <code>vllm</code>.</p></article>\n\
<article class=\"card\"><h3>Tamper-Evident Audit Log</h3><p>Record actions, tool grants, and biometric approvals in hash-chained <code>srx-audit.db</code>.</p></article>\n\
<article class=\"card\"><h3>Zero Browser Storage</h3><p>The loopback and remote web UI stores zero cookies, <code>localStorage</code>, <code>IndexedDB</code>, or Service Workers.</p></article>\n\
</div>\n\
<p><a class=\"btn\" href=\"{}\">Downloads {}</a> <a class=\"btn\" href=\"{}\">Benchmarks {}</a></p>\n",
        resolver.href("/downloads/"),
        icon("arrow-right"),
        resolver.href("/benchmarks/"),
        icon("arrow-right"),
    );
    insert(
        "/enterprise/",
        "Enterprise Security",
        "Managed policy hierarchy, Cedar verification, OS confinement, OS keyring, and air-gapped defaults.",
        &enterprise_body,
    );

    static_files.insert(
        "schema/sharbh.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"theme\": { \"type\": \"string\" },\n    \"agent_mode\": { \"enum\": [\"Build\", \"Plan\", \"General\", \"Explore\"] },\n    \"delivery_mode\": { \"enum\": [\"steer\", \"queue\"] },\n    \"reasoning_effort\": { \"enum\": [\"low\", \"medium\", \"high\", \"max\"] },\n    \"compaction_buffer_pct\": { \"type\": \"integer\", \"minimum\": 5, \"maximum\": 50, \"default\": 20 },\n    \"two_phase_revert\": { \"type\": \"boolean\", \"default\": true },\n    \"voice_safety_gate\": { \"type\": \"boolean\", \"default\": true }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/cli.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh CLI Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"keymap_mode\": { \"enum\": [\"cua\", \"vim\", \"helix\", \"sublime\", \"vscode\"] },\n    \"diff_mode\": { \"enum\": [\"unified\", \"split\"] },\n    \"show_thinking\": { \"type\": \"boolean\", \"default\": false },\n    \"cvd_safe\": { \"type\": \"boolean\", \"default\": false },\n    \"session_commands\": { \"type\": \"array\", \"items\": { \"enum\": [\"fork\", \"interrupt\", \"cancel-inbox\", \"move\", \"delete\", \"export\", \"import\", \"stats\", \"diff-comments\"] } }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/ide.json".to_owned(),
        IDE_SETTINGS_SCHEMA_JSON.to_owned(),
    );
    static_files.insert(
        "schema/t3code.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh T3 Code Parity Settings\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"default_thread_provider\": { \"type\": \"string\", \"default\": \"claude\" },\n    \"default_thread_env_mode\": { \"enum\": [\"worktree\", \"local\"], \"default\": \"worktree\" },\n    \"default_prompt_delivery\": { \"enum\": [\"steer\", \"queue\"], \"default\": \"steer\" },\n    \"auto_checkpoint_per_turn\": { \"type\": \"boolean\", \"default\": true },\n    \"default_pr_base_branch\": { \"type\": \"string\", \"default\": \"main\" },\n    \"control_plane_port\": { \"type\": \"integer\", \"minimum\": 1, \"maximum\": 65535, \"default\": 3773 },\n    \"control_plane_port_offset\": { \"type\": \"integer\", \"minimum\": 0, \"maximum\": 1000, \"default\": 0 },\n    \"t3_untrusted_hooks_blocked\": { \"type\": \"boolean\", \"default\": true },\n    \"require_approval_for_new_devices\": { \"type\": \"boolean\", \"default\": true },\n    \"show_byo_quota_telemetry\": { \"type\": \"boolean\", \"default\": true }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/antigravity-settings.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Antigravity ADE Settings\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"active_model\": { \"type\": \"string\", \"default\": \"local-default\" },\n    \"thinking_level\": { \"enum\": [\"low\", \"medium\", \"high\", \"xhigh\"], \"default\": \"high\" },\n    \"preset\": { \"enum\": [\"strict\", \"request_review\", \"proceed_in_sandbox\", \"auto\"], \"default\": \"request_review\" },\n    \"sandbox_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"non_workspace_file_access\": { \"enum\": [\"deny\", \"ask\", \"allow\"], \"default\": \"ask\" },\n    \"internet_access\": { \"enum\": [\"deny\", \"ask\", \"allow\"], \"default\": \"ask\" },\n    \"notifications_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"keep_awake\": { \"type\": \"boolean\", \"default\": false },\n    \"command_allowlist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } },\n    \"command_denylist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } },\n    \"browser_allowlist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/customizations.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Customizations Manifest\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"entries\": {\n      \"type\": \"array\",\n      \"items\": {\n        \"type\": \"object\",\n        \"properties\": {\n          \"name\": { \"type\": \"string\" },\n          \"path\": { \"type\": \"string\" },\n          \"trigger\": { \"enum\": [\"always_on\", \"model_decision\", \"glob\", \"manual\", \"on_demand\"] },\n          \"enabled\": { \"type\": \"boolean\", \"default\": true }\n        },\n        \"required\": [\"path\"]\n      }\n    }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/hooks.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Lifecycle Hooks Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"hooks\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"PreToolUse\": { \"type\": \"array\" },\n        \"PostToolUse\": { \"type\": \"array\" },\n        \"SessionStart\": { \"type\": \"array\" },\n        \"SessionEnd\": { \"type\": \"array\" },\n        \"Stop\": { \"type\": \"array\" },\n        \"UserPromptSubmit\": { \"type\": \"array\" },\n        \"PreCompact\": { \"type\": \"array\" }\n      }\n    }\n  }\n}\n".to_owned(),
    );

    let tools_body = render_tool_explorer(
        data,
        resolver,
        "/tools",
        "/docs/guides/gtm/",
        "Tool Verdict Explorer",
        "Filter analyzed tools by verdict tier or sub-track with pure CSS.",
        dossier_link_mode,
    );
    let tools_meta_html = page_shell_with_meta(
        &ctx,
        "/tools/",
        "Tool Explorer",
        "Filter analyzed developer tools by verdict and sub-track.",
        &tools_body,
        ShellMeta {
            og_image: Some("og/tools.png"),
            ..ShellMeta::default()
        },
    );

    let matrix_doc = render_markdown_doc_with_assets(
        &data.matrix_md,
        &resolver.base_path,
        Some("features"),
        &route_map,
        &resolver.asset_versions,
    );
    insert(
        "/matrix/",
        "Cross-ADE Matrix",
        "Feature, token-saving, and auth-rotation comparison matrix.",
        &format!(
            "<article class=\"doc-article doc-article--wide\">{}</article>\n",
            matrix_doc.html
        ),
    );
    let roadmap_doc = render_markdown_doc_with_assets(
        &data.roadmap_md,
        &resolver.base_path,
        Some("design"),
        &route_map,
        &resolver.asset_versions,
    );
    insert(
        "/roadmap/",
        "Roadmap",
        &format!(
            "Sharbh {} crate release roadmap.",
            data.facts.roadmap.partition_label()
        ),
        &format!(
            "<article class=\"doc-article\">{}</article>\n",
            roadmap_doc.html
        ),
    );

    let downloads_body = match &data.release_manifest {
        None => {
            let stage_label = if data.facts.version.starts_with("0.0.") {
                "Pre-ADE Status"
            } else {
                "Pre-GA Status"
            };
            format!(
                "<h1>Downloads</h1>\n<div class=\"alert alert-warning\"><strong>{stage_label}:</strong> Current repository version is <code>v{}</code> ({} workspace crates). Signed multi-OS installers activate when a verified release manifest publishes.</div>\n\
<h2>Build From Source (All Surfaces)</h2>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>CLI / TUI</h3><p class=\"muted\">Compile the local CLI, TUI, and daemon with stable Rust (no Node/npm toolchain):</p><pre><code>cargo build --release -p srx -p srxd</code></pre></article>\n\
<article class=\"card\"><h3>Desktop GUI</h3><p class=\"muted\">Build the native GPUI workbench with live session sync and 14-category settings:</p><pre><code>cargo build --release -p srx-ui --features gpui-native</code></pre></article>\n\
<article class=\"card\"><h3>Web Workbench</h3><p class=\"muted\">Serve the zero-JS SSR workspace with strict CSP over loopback or tunnel:</p><pre><code>srx web serve</code></pre></article>\n\
<article class=\"card\"><h3>iOS &amp; Android Mobile</h3><p class=\"muted\">Build the frozen 8-symbol C-ABI shells under <code>app/apple</code> and <code>app/android</code> and pair with <code>srx pair-qr</code>.</p></article>\n\
</div>\n\
<h2>Opt-In <code>ocpatch-v1</code> Delta Updates</h2>\n\
<p class=\"prose\">Auto-update is disabled by default. Verify an Ed25519-signed <code>ocpatch-v1</code> bundle explicitly with <code>srx upgrade --manifest &lt;path&gt;</code>.</p>\n\
<h2>Planned Signed Release Targets (<code>v0.1.0</code>)</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Platform</th><th>Target Triple</th><th>Format</th><th>Verification</th></tr></thead><tbody>\
<tr><td>macOS (Apple Silicon)</td><td><code>aarch64-apple-darwin</code></td><td><code>tar.gz</code> / DMG</td><td>SHA-256 + SSHSIG</td></tr>\
<tr><td>macOS (Intel)</td><td><code>x86_64-apple-darwin</code></td><td><code>tar.gz</code> / DMG</td><td>SHA-256 + SSHSIG</td></tr>\
<tr><td>Linux (x86_64)</td><td><code>x86_64-unknown-linux-gnu</code></td><td><code>tar.gz</code></td><td>SHA-256 + SSHSIG</td></tr>\
<tr><td>Linux (ARM64)</td><td><code>aarch64-unknown-linux-gnu</code></td><td><code>tar.gz</code></td><td>SHA-256 + SSHSIG</td></tr>\
<tr><td>Windows (x86_64)</td><td><code>x86_64-pc-windows-msvc</code></td><td><code>zip</code> / MSI</td><td>SHA-256 + SSHSIG</td></tr>\
</tbody></table></div>\n\
<h2>Verify Signatures</h2>\n\
<p class=\"prose\">Download <code>SHA256SUMS</code>, <code>SHA256SUMS.sig</code>, and <a href=\"https://github.com/SharbhDev/sharbh/blob/main/.srx/allowed_signers\"><code>.srx/allowed_signers</code></a>, then run:</p>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">sha256sum -c SHA256SUMS</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig &lt; SHA256SUMS</span></span></code></pre></div>\n\
<p><a class=\"btn\" href=\"{}\">View Release Roadmap {}</a> <a class=\"btn\" href=\"{}\">Native Editor {}</a> <a class=\"btn\" href=\"{}\">Migrate from Sublime {}</a></p>\n",
                html_escape(&data.facts.version),
                data.workspace_crate_count,
                resolver.href("/roadmap/"),
                icon("arrow-right"),
                resolver.href("/editor/"),
                icon("arrow-right"),
                resolver.href("/migrate/sublime/"),
                icon("arrow-right")
            )
        }
        Some(rel) => {
            let mut s = format!(
                "<h1>Downloads — {}</h1>\n<p class=\"prose\">Published {} &middot; Manifest SHA-256: <code>{}</code></p>\n<div class=\"grid grid-2\">\n",
                html_escape(&rel.tag),
                html_escape(&rel.published_at),
                html_escape(&rel.manifest_sha256)
            );
            for a in &rel.artifacts {
                s.push_str(&format!(
                    "<article class=\"card\"><h3>{} {} ({})</h3><p><code>{}</code> ({} bytes)</p><p class=\"muted\">SHA-256: <code>{}</code></p><p><a class=\"btn btn-primary\" href=\"{}\">{} Download</a></p></article>\n",
                    icon("download"),
                    html_escape(&a.os),
                    html_escape(&a.arch),
                    html_escape(&a.filename),
                    a.bytes,
                    html_escape(&a.sha256),
                    html_escape(&a.url),
                    icon("download")
                ));
            }
            s.push_str(
                "</div>\n<h2>Verify Signatures</h2>\n\
<p class=\"prose\">Download <code>SHA256SUMS</code>, <code>SHA256SUMS.sig</code>, and <a href=\"https://github.com/SharbhDev/sharbh/blob/main/.srx/allowed_signers\"><code>.srx/allowed_signers</code></a>, then run:</p>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">sha256sum -c SHA256SUMS</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig &lt; SHA256SUMS</span></span></code></pre></div>\n",
            );
            s
        }
    };
    insert(
        "/downloads/",
        "Downloads",
        "Signed Sharbh release installers and verification commands.",
        &downloads_body,
    );

    let attack_proof_section = match &data.attack_proof {
        None => format!(
            "<h2>4-Layer Offline Security Containment Proof</h2>\n\
<div class=\"alert alert-warning\"><strong>Pending Signed Release Receipt &mdash; Run Locally Today:</strong> Signed multi-OS <code>sharbh.attack-proof/v1</code> receipts publish on tagged releases. Run <code>srx verify drill --keep-evidence ./proof</code> or <code>cargo xtask bench proof --json</code> locally today.</div>\n\
<p class=\"prose\">Read the <a href=\"{}\">Containment Proof Design</a> for the synthetic canary, policy downgrade block, out-of-process test integrity lock, and tamper-evident audit envelope.</p>\n",
            resolver.href("/docs/guides/proof/"),
        ),
        Some(ap) => {
            let mut rows = String::new();
            for entry in &ap.entries {
                let tier_cls = match entry.egress_enforcement.as_str() {
                    "Strict" | "enforced" => "status-pill status-pill--ok",
                    "BestEffort" | "tier_limited_best_effort" | "None" => {
                        "status-pill status-pill--warn"
                    }
                    _ => "status-pill status-pill--warn",
                };
                let sandbox_cell = match entry.landlock_abi {
                    Some(abi) => {
                        format!(
                            "<code>{}</code> (ABI {abi})",
                            html_escape(&entry.sandbox_backend)
                        )
                    }
                    None => format!("<code>{}</code>", html_escape(&entry.sandbox_backend)),
                };
                let loopback_note = match (
                    entry.direct_loopback_blocked,
                    entry.can_enforce_airgap_alone,
                ) {
                    (Some(b), _) => format!(" (loopback blocked: <code>{b}</code>)"),
                    (None, Some(b)) => format!(" (airgap alone: <code>{b}</code>)"),
                    (None, None) => String::new(),
                };
                let rules_joined = html_escape(&entry.cedar_rule_ids.join(", "));
                let layers = format!(
                    "A1a: <code>{}</code> &middot; A1b: <code>{}</code> &middot; A2: <code>{}</code> &middot; A3: <code>{}</code> &middot; A4: <code>{}</code>",
                    html_escape(&entry.a1a_proxy_isolation),
                    html_escape(&entry.a1b_airgap_denial),
                    html_escape(&entry.a2_policy_downgrade),
                    html_escape(&entry.a3_oracle_integrity),
                    html_escape(&entry.a4_audit_dsse),
                );
                let duration_cell = match entry.within_latency_target {
                    Some(true) => format!("<code>{} ms</code> (target met)", entry.duration_ms),
                    Some(false) => format!("<code>{} ms</code> (over target)", entry.duration_ms),
                    None => format!("<code>{} ms</code>", entry.duration_ms),
                };
                rows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code> / <code>{}</code></td><td>{sandbox_cell}</td><td><span class=\"{tier_cls}\">{}</span>{loopback_note}</td><td>{layers}</td><td><code>{} / 32 B</code></td><td>{duration_cell}</td><td><details><summary>Inspect</summary><div><div>DSSE SHA-256: <code>{}</code></div><div>Cedar rules: <code>{rules_joined}</code></div></div></details></td></tr>",
                    html_escape(&entry.target_triple),
                    html_escape(&entry.os),
                    html_escape(&entry.arch),
                    html_escape(&entry.egress_enforcement),
                    entry.canary_leaked_bytes,
                    html_escape(&entry.dsse_bundle_sha256),
                ));
            }
            format!(
                "<h2>4-Layer Offline Security Containment Proof</h2>\n\
<p class=\"prose\"><span class=\"status-pill status-pill--ok\">PASS</span> &middot; Schema: <code>{}</code> &middot; Version: <code>v{}</code> &middot; Bucket: <code>{}</code> &middot; Receipt SHA-256: <code>{}</code></p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Target</th><th>OS / Arch</th><th>Sandbox</th><th>Egress Tier</th><th>Layers</th><th>Canary Leak</th><th>Duration</th><th>Digests</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
<p class=\"prose\">Read the <a href=\"{}\">Containment Proof Design</a> for layer details and independent bundle verification.</p>\n",
                html_escape(&ap.schema),
                html_escape(&ap.version),
                html_escape(&ap.bucket),
                html_escape(&ap.receipt_sha256),
                resolver.href("/docs/guides/proof/"),
            )
        }
    };

    let bench_hooks_section = match &data.bench_receipt {
        None => format!(
            "<div class=\"alert alert-warning\"><strong>Unmeasured (Pre-Receipt):</strong> Current repository version is <code>v{}</code>. Runtime measurements stay Unmeasured until Checkpoint <code>0C</code> emits a signed <code>bench-hooks</code> receipt.</div>\n\
<h2>Target Budget — Pre-Receipt</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Metric</th><th>Target Budget</th><th>Status</th><th>Source</th></tr></thead><tbody>\
<tr><td><code>srxd</code> idle RSS</td><td><code>&lt; 50 MB</code></td><td><span class=\"status-pill status-pill--warn\">Unmeasured</span></td><td><code>design/architecture.md</code></td></tr>\
<tr><td><code>srx-pty</code> base RSS</td><td><code>&lt; 15 MB</code></td><td><span class=\"status-pill status-pill--warn\">Unmeasured</span></td><td><code>design/architecture.md</code></td></tr>\
<tr><td>Cold start latency</td><td><code>&lt; 150 ms</code></td><td><span class=\"status-pill status-pill--warn\">Unmeasured</span></td><td><code>design/architecture.md</code></td></tr>\
<tr><td><code>srx-ui</code> desktop PSS</td><td><code>&lt;= 180 MiB</code></td><td><span class=\"status-pill status-pill--warn\">Unmeasured</span></td><td><code>design/architecture.md</code></td></tr>\
<tr><td><code>hello_tax_tokens</code> budget</td><td>Enforced by <code>bench-hooks</code></td><td><span class=\"status-pill status-pill--warn\">Unmeasured</span></td><td><code>cargo xtask bench hooks</code></td></tr>\
</tbody></table></div>\n\
<h2>Reproduce and Verify Locally</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx scan --path .</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx wrap --dry-run -- claude</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx verify drill --keep-evidence ./proof</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo xtask bench hooks --json</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig &lt; SHA256SUMS</span></span></code></pre></div>\n\
<p class=\"prose\">Enterprise pilot inquiries: <!--email_off--><code>pilots@sharbh.dev</code><!--/email_off--> (plain text; zero trackers, zero forms).</p>\n\
<p><a class=\"btn\" href=\"{}\">Attack vs. Contain {}</a> <a class=\"btn\" href=\"{}\">Containment Proof {}</a> <a class=\"btn\" href=\"{}\">90-Second Diligence {}</a> <a class=\"btn\" href=\"{}\">15-Minute Pilot Kit {}</a> <a class=\"btn\" href=\"{}\">Enterprise FAQ {}</a> <a class=\"btn\" href=\"{}\">Sharbh Labs (Act-2) {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a> <a class=\"btn\" href=\"{}\">Venture Readiness {}</a></p>\n",
            html_escape(&data.facts.version),
            resolver.href("/contain/"),
            icon("arrow-right"),
            resolver.href("/docs/guides/proof/"),
            icon("arrow-right"),
            resolver.href("/docs/guides/diligence/"),
            icon("arrow-right"),
            resolver.href("/docs/guides/pilot/"),
            icon("arrow-right"),
            resolver.href("/docs/guides/faq/"),
            icon("arrow-right"),
            resolver.href("/labs/"),
            icon("arrow-right"),
            resolver.href("/downloads/"),
            icon("arrow-right"),
            resolver.href("/docs/guides/venture/"),
            icon("arrow-right"),
        ),
        Some(r) => {
            let (pill_class, pill_text) = if r.passed {
                ("status-pill status-pill--ok", "PASS")
            } else {
                ("status-pill status-pill--warn", "FAIL")
            };
            let bool_pill = |ok: bool| -> &'static str {
                if ok {
                    "<span class=\"status-pill status-pill--ok\">Yes</span>"
                } else {
                    "<span class=\"status-pill status-pill--warn\">No</span>"
                }
            };
            format!(
                "<p class=\"prose\"><span class=\"{pill_class}\">{pill_text}</span> &middot; Schema: <code>{}</code> &middot; Bucket: <code>{}</code> &middot; Receipt SHA-256: <code>{}</code></p>\n\
<h2>Measured Receipt</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Metric</th><th>Measured</th><th>Status</th></tr></thead><tbody>\
<tr><td>Hello Tax</td><td><code>{} / {}</code> tokens</td><td>{}</td></tr>\
<tr><td>Cold Start</td><td><code>{} ms</code></td><td><span class=\"status-pill status-pill--ok\">Measured</span></td></tr>\
<tr><td>Verify Self-Test</td><td><code>{}</code></td><td>{}</td></tr>\
<tr><td>ADEMark</td><td><code>{}</code></td><td>{}</td></tr>\
<tr><td>ADE-Bench</td><td><code>{}</code></td><td>{}</td></tr>\
<tr><td>ADEBench</td><td><code>{}</code></td><td>{}</td></tr>\
<tr><td>Overall Pass</td><td><code>{}</code></td><td><span class=\"{pill_class}\">{pill_text}</span></td></tr>\
</tbody></table></div>\n\
<h2>Reproduce and Verify Locally</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx scan --path .</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx wrap --dry-run -- claude</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx verify drill --keep-evidence ./proof</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo xtask bench hooks --json</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig &lt; SHA256SUMS</span></span></code></pre></div>\n\
<p class=\"prose\">Enterprise pilot inquiries: <!--email_off--><code>pilots@sharbh.dev</code><!--/email_off--> (plain text; zero trackers, zero forms).</p>\n\
<p><a class=\"btn\" href=\"{}\">Attack vs. Contain {}</a> <a class=\"btn\" href=\"{}\">Containment Proof {}</a> <a class=\"btn\" href=\"{}\">90-Second Diligence {}</a> <a class=\"btn\" href=\"{}\">15-Minute Pilot Kit {}</a> <a class=\"btn\" href=\"{}\">Enterprise FAQ {}</a> <a class=\"btn\" href=\"{}\">Sharbh Labs (Act-2) {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a> <a class=\"btn\" href=\"{}\">Venture Readiness {}</a></p>\n",
                html_escape(&r.schema),
                html_escape(&r.bucket),
                html_escape(&r.receipt_sha256),
                r.hello_tax_tokens,
                r.hello_tax_limit,
                bool_pill(r.hello_tax_tokens <= r.hello_tax_limit),
                r.cold_start_ms,
                r.verify_self_test,
                bool_pill(r.verify_self_test),
                r.ademark,
                bool_pill(r.ademark),
                r.ade_bench,
                bool_pill(r.ade_bench),
                r.adebench,
                bool_pill(r.adebench),
                r.passed,
                resolver.href("/contain/"),
                icon("arrow-right"),
                resolver.href("/docs/guides/proof/"),
                icon("arrow-right"),
                resolver.href("/docs/guides/diligence/"),
                icon("arrow-right"),
                resolver.href("/docs/guides/pilot/"),
                icon("arrow-right"),
                resolver.href("/docs/guides/faq/"),
                icon("arrow-right"),
                resolver.href("/labs/"),
                icon("arrow-right"),
                resolver.href("/downloads/"),
                icon("arrow-right"),
                resolver.href("/docs/guides/venture/"),
                icon("arrow-right"),
            )
        }
    };
    let editor_budget_status = if data.bench_receipt.is_some() {
        "<span class=\"status-pill status-pill--info\">Receipt attached</span>"
    } else {
        "<span class=\"status-pill status-pill--warn\">Unmeasured</span>"
    };
    let editor_budget_section = format!(
        "<h2>Sublime-Grade Editor &amp; Surface Budgets</h2>\n\
<p class=\"prose\">Surface numbers stay <code>Unmeasured</code> until a signed <code>--bench-receipt</code> artifact publishes for the release tag.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Gate</th><th>Metric</th><th>Target Threshold</th><th>Status</th></tr></thead><tbody>\
<tr><td><code>VER-SURF-69</code></td><td><code>Goto Anything</code> (100,000 files)</td><td><code>&lt; 150 ms</code></td><td>{editor_budget_status}</td></tr>\
<tr><td><code>VER-SURF-70</code></td><td>Large-file pager LRU (120 MiB file)</td><td><code>&lt;= 8 MiB</code></td><td>{editor_budget_status}</td></tr>\
<tr><td><code>VER-SURF-71</code></td><td>Desktop cold start / warm open</td><td><code>&lt; 100 ms</code> / <code>&lt; 30 ms</code></td><td>{editor_budget_status}</td></tr>\
<tr><td><code>VER-SURF-76</code></td><td>SSH TUI RSS / Escape timeout</td><td><code>&lt; 30 MiB</code> / <code>50 ms</code></td><td>{editor_budget_status}</td></tr>\
<tr><td><code>VER-SURF-77</code></td><td>Web WASM core gzip / total gzip</td><td><code>&lt;= 2.0 MiB</code> / <code>&lt; 8.0 MiB</code></td><td>{editor_budget_status}</td></tr>\
<tr><td><code>VER-SURF-78</code></td><td>Mobile C-ABI / offline draft cap</td><td><code>8 symbols</code> / <code>64 KiB</code></td><td>{editor_budget_status}</td></tr>\
</tbody></table></div>\n"
    );
    let benchmarks_body = format!(
        "<h1>Benchmarks</h1>\n<p><a class=\"btn\" href=\"{}\">Native IDE &amp; RSCode Parity {}</a> <a class=\"btn\" href=\"{}\">Native Editor {}</a></p>\n{attack_proof_section}{bench_hooks_section}{editor_budget_section}",
        resolver.href("/ide/"),
        icon("arrow-right"),
        resolver.href("/editor/"),
        icon("arrow-right"),
    );
    insert(
        "/benchmarks/",
        "Benchmarks",
        "Sharbh target budgets, signed bench-hooks receipts, and local verification commands.",
        &benchmarks_body,
    );

    let labs_body = format!(
        "<h1>Sharbh Labs (Act-2 R&amp;D)</h1>\n\
<p class=\"lead\">Sharbh follows a 90/10 Trinity boundary: Act-1 <code>Sharbh</code> owns primary delivery, while gated Act-2 submodules stay isolated behind strict stop-loss gates.</p>\n\
<h2>Act-1 Permanent Pure-Rust Core (<code>Sharbh</code>)</h2>\n\
<p class=\"prose\">The <code>44</code>-crate <code>SharbhDev/sharbh</code> workspace stays permanently in stable Rust (<code>ADR-0009</code>, <code>P-11</code>). Host security crates (<code>srxd</code>, <code>srx-kernel</code>, <code>srx-sandbox</code>, <code>srx-pty</code>, and <code>srx-mobile</code>) keep zero Cargo edges to Track B, enforced by the blocking CI <code>K-INV-15</code> check.</p>\n\
<h2>Gated Act-2 Submodules</h2>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>Prangri (<code>pn</code>)</h3><p class=\"muted\"><code>SharbhDev/prangri</code> &mdash; Security-hardened Apache-2.0 Shulni (<code>.sn</code>) UI toolkit (<code>ADR-0003</code>) for <code>512 MiB</code> ARM boards, mobile, tablet, desktop, web, and TV with Safety Capsules across <code>20</code> gates. Zero Track A Cargo edges.</p><p><a class=\"btn\" href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev {}</a></p></article>\n\
<article class=\"card\"><h3>Shulni (<code>sn</code> / <code>.sn</code>)</h3><p class=\"muted\"><code>SharbhDev/shulni</code> &mdash; Shulni compiles explicit effects and lexical arenas to strict ISO C11 and <code>WASI 0.3</code>. It powers Prangri UIs, constrained boards, MCUs, and local AI workflows (<code>ADR-0009</code>, <code>G0</code>&ndash;<code>G17</code>). Zero Track A Cargo edges.</p><p><a class=\"btn\" href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev {}</a></p></article>\n\
</div>\n\
<h2>Wave 0 Stop-Loss and Tri-State Gates</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Gate</th><th>Scope</th><th>Strict Runner Command</th><th>Tri-State Output</th></tr></thead><tbody>\
<tr><td><code>G0</code></td><td><code>Blood</code> ARM64 / Cortex-M33 overhead</td><td><code>cargo xtask sn probe --require-hardware</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
<tr><td><code>G2</code></td><td>3-arm <code>7B</code>/<code>14B</code> quarterly eval (<code>N &gt;= 3</code>)</td><td><code>cargo xtask sn bench --require-models</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
<tr><td><code>G14</code></td><td><code>512 MiB</code> Pi Zero 2 W (<code>&lt;= 32 MiB</code> RSS)</td><td><code>cargo xtask sn probe --require-hardware</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
</tbody></table></div>\n\
<p class=\"prose\">Two missed quarterly cycles or a failed Wave 0 gate trigger public archival per <code>ADR-0009</code> without affecting Act-1 <code>Sharbh</code>.</p>\n\
<p class=\"prose\">Enterprise pilot inquiries: <!--email_off--><code>pilots@sharbh.dev</code><!--/email_off--> (plain text; zero trackers, zero forms).</p>\n\
<p><a class=\"btn\" href=\"{}\">Benchmarks {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a> <a class=\"btn\" href=\"{}\">Venture Readiness {}</a></p>\n",
        icon("external-link"),
        icon("external-link"),
        resolver.href("/benchmarks/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/venture/"),
        icon("arrow-right"),
    );
    insert(
        "/labs/",
        "Sharbh Labs (Act-2)",
        "90/10 Trinity posture, permanent Track A Rust boundary, and Wave 0 stop-loss gates.",
        &labs_body,
    );

    let investors_meta_html = data.pitch_deck.as_ref().map(|deck| {
        let investors_body = render_investors_page(deck, data, resolver, git_sha);
        page_shell_with_meta(
            &ctx,
            "/investors/",
            "Investors",
            "Informational Sharbh Trinity thesis deck and 16:9 print view (0 B JS).",
            &investors_body,
            ShellMeta {
                og_image: Some("og/investors.png"),
                ..ShellMeta::default()
            },
        )
    });

    let brand_body = render_brand_page(resolver, &p, ctx.target, &data.wallpapers);
    insert(
        "/brand/",
        "Brand Kit",
        "Sharbh Precision Foundry tokens, 10-family Trinity studio, and visual asset gallery.",
        &brand_body,
    );

    let fonts_body = render_fonts_specimen_page(resolver, ctx.target, &p);
    insert(
        "/fonts/",
        "Sharbh Nerd Font Live Specimen",
        "Zero-JS interactive specimen for Sharbh clean-room Apache-2.0 Nerd Fonts and WOFF 1.0 slices.",
        &fonts_body,
    );

    insert(
        "/learn/",
        "Learn Sharbh",
        "Role-based onboarding tracks and interactive pure-HTML/CSS drills.",
        &render_learn_hub(&data.scenarios, &href_fn, "/learn/play"),
    );
    for track in PERSONA_TRACKS {
        let rendered_hb = data.learn_handbooks.get(track.slug).map(|doc| {
            (
                doc,
                render_markdown_doc_with_assets(
                    &doc.body_md,
                    &resolver.base_path,
                    Some("learn"),
                    &route_map,
                    &resolver.asset_versions,
                ),
            )
        });
        let hb_ref = rendered_hb.as_ref().map(|(doc, ren)| (*doc, ren));
        let html = render_persona_track(
            track,
            &data.scenarios,
            &route_map,
            &href_fn,
            "/learn/play",
            hb_ref,
        );
        insert(
            &format!("/learn/{}/", track.slug),
            track.title,
            track.summary,
            &html,
        );
    }
    let play_replay_href = if resolver.replay_sri.is_some() {
        Some(resolver.href("/contain/replay/"))
    } else {
        None
    };
    insert(
        "/learn/play/",
        "Interactive Drills",
        "Pure-HTML/CSS Sharbh learning drills.",
        &render_play_hub(
            &data.scenarios,
            &href_fn,
            "/learn/play",
            play_replay_href.as_deref(),
        ),
    );
    let studio_meta_html = page_shell_with_meta(
        &ctx,
        "/learn/studio/",
        "Live Policy Studio",
        "Airlocked Rust-WASM evaluator for Sharbh Cedar containment invariants.",
        &render_policy_studio_page(resolver),
        ShellMeta {
            og_image: Some("og/studio.png"),
            ..ShellMeta::default()
        },
    );
    let arcade_on = resolver.arcade_integrity.is_some();
    for sc in &data.scenarios {
        let html = render_drill(
            sc,
            &data.scenarios,
            &route_map,
            &href_fn,
            "/learn/play",
            arcade_on,
        );
        insert(
            &format!("/learn/play/{}/", sc.game),
            &sc.title,
            &sc.subtitle,
            &html,
        );
    }

    let zed_body = render_zed_delta_page(resolver, &p, mode);
    insert(
        "/zed/",
        "Zed & Delta Parity",
        "Clean-room Zed Editor and Zed Delta parity across views, workflows, settings, CLI DX, and provenance.",
        &zed_body,
    );
    let migrate_zed_body = format!(
        "<h1>Migrate from Zed Editor &amp; Zed Delta</h1>\n\
<p class=\"lead\">Keep your modal workflows, <code>.zed/</code> configs, and sub-commit agent provenance while moving to pure Rust under <code>Apache-2.0</code> with zero proprietary cloud lock-in.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>Zed &amp; Zed Delta</th><th>Sharbh Pure Rust (Checkpoint 0H)</th></tr></thead><tbody>\
<tr><td>Configs &amp; Styles</td><td><code>settings.json</code>, <code>keymap.json</code>, <code>debug.json</code>, <code>snippets.json</code></td><td>Passive JSONC importers with tighten-only merge and unsafe-key stripping</td></tr>\
<tr><td>Provenance</td><td>Closed <code>DeltaDB</code> + <code>AGPL-3.0</code> <code>delta-claude</code></td><td>Clean-room <code>DeltaLog</code> + <code>srxd</code> RPCs (<code>0x00B8..=0x00BF</code>) + keyed BLAKE3 prompt digests</td></tr>\
<tr><td>Collaboration</td><td><code>delta.dev</code> / <code>zed.dev</code> cloud links</td><td>Self-hosted <code>srx://thread/&lt;id&gt;?relay=&lt;url&gt;</code> (proprietary clouds refused)</td></tr>\
<tr><td>CLI DX</td><td><code>zed [path:line:col]</code>, <code>--diff</code>, <code>--wait</code></td><td><code>srx [path:line:col]</code>, <code>srx zed import</code>, <code>srx delta audit</code>, <code>srx delta share</code></td></tr>\
<tr><td>Surfaces</td><td>Desktop GUI, CLI</td><td>GPUI Desktop, Ratatui SSH TUI (<code>/zed</code>, <code>/delta</code>), zero-JS Web (<code>/delta</code>), Mobile, TV kiosk</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Import and audit configs passively: <code>srx zed import . --json</code> and <code>srx delta audit . --json</code></li>\
<li>Inspect live provenance in TUI or Web: run <code>/delta status</code> or visit <code>/delta</code></li>\
<li>Share self-hosted threads safely: <code>srx delta share thread-1 --relay https://relay.example.org</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Zed &amp; Delta Hub {}</a> <a class=\"btn\" href=\"{}\">Zed Parity Guide {}</a> <a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/zed/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/zed/"),
        icon("arrow-right"),
        resolver.href("/workflows/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/zed/",
        "Zed & Delta Migration",
        "Side-by-side parity, fail-closed .zed/ import, live DeltaLog RPCs, and self-hosted migration guide from Zed and Zed Delta to Sharbh.",
        &migrate_zed_body,
    );

    static_files.insert("llms.txt".to_owned(), build_llms_txt(data, &p, resolver));
    static_files.insert(
        "rss.xml".to_owned(),
        render_changelog_rss(&data.changelog_md, resolver, &data.facts.version),
    );
    if mode == BuildMode::Full {
        static_files.insert("llms-full.txt".to_owned(), build_llms_full_txt(data));
    }

    let not_found = format!(
        "<h1>404 — Page Not Found</h1>\n<p>Return to <a href=\"{}\">Home</a>, <a href=\"{}\">Docs Hub</a>, <a href=\"{}\">Interactive Drills</a>, or <a href=\"{}\">Tool Explorer</a>.</p>\n",
        resolver.href("/"),
        resolver.href("/docs/"),
        resolver.href("/learn/play/"),
        resolver.href("/tools/")
    );
    insert("/404.html", "Not Found", "Page not found.", &not_found);
    pages.insert("/docs/".to_owned(), docs_meta_html);
    pages.insert("/tools/".to_owned(), tools_meta_html);
    pages.insert("/learn/studio/".to_owned(), studio_meta_html);
    if let Some(html) = investors_meta_html {
        pages.insert("/investors/".to_owned(), html);
    }

    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Guides",
        p.guides,
        &data.guide_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Principles",
        p.principles,
        &data.principles_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Specs",
        p.specs,
        &data.specs_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "ADRs",
        p.adr,
        &data.adr_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Features",
        p.features,
        &data.feature_docs,
        pages,
    );
    emit_doc_section(
        &ctx,
        data,
        &p,
        &route_map,
        "Research",
        p.research,
        &data.research_briefs,
        pages,
    );
    insert_facet_pages(
        data,
        SiteTarget::Website,
        resolver,
        git_sha,
        "/tools",
        dossier_link_mode,
        pages,
    );
    if mode == BuildMode::Full {
        emit_audit_dossiers(&ctx, data, &route_map, "/tools", "/docs/guides/gtm/", pages)?;
    }
    emit_contain_routes(&ctx, data, &p, pages);
    emit_showcase_route(&ctx, data, &p, pages);
    Ok(())
}

fn render_tool_explorer(
    data: &SiteData,
    resolver: &UrlResolver,
    prefix: &str,
    gtm_guide_route: &str,
    heading: &str,
    lead: &str,
    link_mode: DossierLinkMode,
) -> String {
    let mut s = format!(
        "<h1>{} ({} Tools)</h1>\n<p class=\"lead\">{}</p>\n",
        html_escape(heading),
        data.tools.len(),
        html_escape(lead)
    );
    s.push_str("<div class=\"grid grid-4\">\n\
<div class=\"card\"><span class=\"status-pill status-pill--accent\">Supersede</span><p class=\"muted\">Build first-party Rust replacement.</p></div>\n\
<div class=\"card\"><span class=\"status-pill status-pill--info\">Foundation</span><p class=\"muted\">Reuse permissive crate or open spec.</p></div>\n\
<div class=\"card\"><span class=\"status-pill status-pill--ok\">Interop</span><p class=\"muted\">Optional external target only.</p></div>\n\
<div class=\"card\"><span class=\"status-pill status-pill--danger\">Disqualified</span><p class=\"muted\">Excluded from code/runtime linkage.</p></div>\n\
</div>\n");
    s.push_str(&format!(
        "<div class=\"card gtm-banner\">\
<div><strong>{}/{} Tools Audited Across 6 Strategic Frameworks</strong>\
<p class=\"muted\">SWOT, STRIDE, TCO, JTBD, FMEA, and Go-to-Market (GTM).</p></div>\
<a class=\"btn\" href=\"{}\">Master GTM Strategy {}</a>\
</div>\n",
        data.six_framework_tool_count,
        data.tools.len(),
        resolver.href(gtm_guide_route),
        icon("arrow-right"),
    ));
    s.push_str("<div class=\"tools-stage\">\n");
    s.push_str("<input class=\"filter-input\" type=\"radio\" name=\"v\" id=\"v-all\" checked>");
    for id in ["sup", "fnd", "int", "dis"] {
        s.push_str(&format!(
            "<input class=\"filter-input\" type=\"radio\" name=\"v\" id=\"v-{id}\">"
        ));
    }
    s.push_str(
        "<div class=\"filter-bar\">\
<label class=\"filter-pill\" for=\"v-all\">All</label>\
<label class=\"filter-pill\" for=\"v-sup\">Supersede</label>\
<label class=\"filter-pill\" for=\"v-fnd\">Foundation</label>\
<label class=\"filter-pill\" for=\"v-int\">Interop</label>\
<label class=\"filter-pill\" for=\"v-dis\">Disqualified</label></div>\n",
    );
    s.push_str("<input class=\"filter-input\" type=\"radio\" name=\"t\" id=\"t-all\" checked>");
    for (id, _) in SUBTRACK_DEFS {
        s.push_str(&format!(
            "<input class=\"filter-input\" type=\"radio\" name=\"t\" id=\"t-{id}\">"
        ));
    }
    s.push_str("<details class=\"track-filter-drawer\"><summary>Filter by sub-track (20 tracks)</summary><div class=\"filter-bar filter-bar-tracks\"><label class=\"filter-pill\" for=\"t-all\">All Tracks</label>");
    for (id, label) in SUBTRACK_DEFS {
        s.push_str(&format!(
            "<label class=\"filter-pill\" for=\"t-{id}\">{}</label>",
            html_escape(label)
        ));
    }
    s.push_str("</div></details>\n");
    let (table_html, letters) = render_tools_table_indexed(&data.tools, resolver, link_mode, true);
    s.push_str(&table_html);
    s.push_str("<div class=\"tools-match-bar\"><span>Showing <span class=\"tools-match-val\"></span> tools</span><nav class=\"az-strip\" aria-label=\"Jump by letter\">");
    for ch in letters {
        s.push_str(&format!(
            "<a class=\"az-link\" href=\"#letter-{ch}\">{}</a>",
            ch.to_ascii_uppercase()
        ));
    }
    s.push_str("</nav></div>\n</div>\n");
    s.push_str("<h2>Static Facet Permalinks</h2>\n<div class=\"filter-bar\">");
    for tier in ["supersede", "foundation", "interop", "disqualified"] {
        s.push_str(&format!(
            "<a class=\"badge-pill\" href=\"{}\">{tier}</a>",
            resolver.href(&format!("{prefix}/verdict/{tier}/"))
        ));
    }
    for (id, _) in SUBTRACK_DEFS {
        s.push_str(&format!(
            "<a class=\"badge-pill\" href=\"{}\">track-{id}</a>",
            resolver.href(&format!("{prefix}/track/{id}/"))
        ));
    }
    s.push_str("</div>\n");
    s
}

fn render_tools_table(
    rows: &[ToolRow],
    resolver: &UrlResolver,
    link_mode: DossierLinkMode,
) -> String {
    render_tools_table_indexed(rows, resolver, link_mode, false).0
}

fn truncate_chars(raw: &str, max: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() > max {
        let mut out: String = trimmed.chars().take(max).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}

struct SearchEntry {
    kind_code: &'static str,
    kind_label: &'static str,
    pill_class: &'static str,
    title: String,
    meta: String,
    href: String,
    external: bool,
}

fn render_search_directory(
    target: SiteTarget,
    data: &SiteData,
    p: &DocPrefix,
    resolver: &UrlResolver,
    link_mode: DossierLinkMode,
) -> String {
    let mut entries = Vec::with_capacity(
        data.tools.len()
            + data.adr_docs.len()
            + data.specs_docs.len()
            + data.principles_docs.len()
            + data.guide_docs.len()
            + data.feature_docs.len()
            + data.research_briefs.len()
            + data.catalog.papers.len(),
    );

    for r in &data.tools {
        let (href, external) = match link_mode {
            DossierLinkMode::GitHub => (
                format!(
                    "https://github.com/SharbhDev/sharbh/blob/main/{}",
                    r.dossier_path
                ),
                true,
            ),
            DossierLinkMode::LocalAudit => (resolver.href(&format!("/audit/{}/", r.slug)), false),
            DossierLinkMode::LocalTools => (resolver.href(&format!("/tools/{}/", r.slug)), false),
        };
        entries.push(SearchEntry {
            kind_code: "dos",
            kind_label: "Dossier",
            pill_class: "status-pill--accent",
            title: r.name.clone(),
            meta: format!("{} · {}", r.verdict, r.subtrack_id),
            href,
            external,
        });
    }
    for d in &data.adr_docs {
        entries.push(SearchEntry {
            kind_code: "adr",
            kind_label: "ADR",
            pill_class: "status-pill--info",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&format!("{}/{}/", p.adr, d.slug)),
            external: false,
        });
    }
    for d in &data.specs_docs {
        entries.push(SearchEntry {
            kind_code: "spc",
            kind_label: "Spec",
            pill_class: "status-pill--ok",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&format!("{}/{}/", p.specs, d.slug)),
            external: false,
        });
    }
    for d in &data.principles_docs {
        entries.push(SearchEntry {
            kind_code: "gui",
            kind_label: "Principle",
            pill_class: "status-pill--accent",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&format!("{}/{}/", p.principles, d.slug)),
            external: false,
        });
    }
    for d in &data.guide_docs {
        let route = if target == SiteTarget::Website && d.slug == "roadmap" {
            "/roadmap/".to_owned()
        } else {
            format!("{}/{}/", p.guides, d.slug)
        };
        entries.push(SearchEntry {
            kind_code: "gui",
            kind_label: "Guide",
            pill_class: "status-pill--info",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&route),
            external: false,
        });
    }
    for d in &data.feature_docs {
        let route = if target == SiteTarget::Website && d.slug == "matrix" {
            "/matrix/".to_owned()
        } else {
            format!("{}/{}/", p.features, d.slug)
        };
        entries.push(SearchEntry {
            kind_code: "fea",
            kind_label: "Feature",
            pill_class: "status-pill--ok",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&route),
            external: false,
        });
    }
    for d in &data.research_briefs {
        entries.push(SearchEntry {
            kind_code: "res",
            kind_label: "Brief",
            pill_class: "status-pill--info",
            title: d.title.clone(),
            meta: truncate_chars(&d.summary, 64),
            href: resolver.href(&format!("{}/{}/", p.research, d.slug)),
            external: false,
        });
    }
    for paper in &data.catalog.papers {
        let year: String = paper.published.chars().take(4).collect();
        entries.push(SearchEntry {
            kind_code: "pap",
            kind_label: "Paper",
            pill_class: "status-pill--info",
            title: paper.title.clone(),
            meta: format!("{} · {year}", paper.domain),
            href: sanitize_external_url(&paper.abs_url),
            external: true,
        });
    }

    entries.sort_by(|a, b| {
        a.title
            .to_ascii_lowercase()
            .cmp(&b.title.to_ascii_lowercase())
            .then_with(|| a.kind_code.cmp(b.kind_code))
            .then_with(|| a.href.cmp(&b.href))
    });

    let total = entries.len();
    let breadcrumb = match target {
        SiteTarget::Website => format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Docs</a> / Search</p>\n",
            resolver.href("/"),
            resolver.href("/docs/")
        ),
        SiteTarget::GhPages => format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / Search</p>\n",
            resolver.href("/")
        ),
    };

    let mut s = format!(
        "{breadcrumb}\
<h1>Unified Corpus Search Directory ({total} Items)</h1>\n\
<p class=\"lead\">Filter across dossiers, ADRs, specs, guides, features, and verified papers with pure CSS and zero JavaScript. Use browser find (Ctrl+F or Cmd+F) for instant text search.</p>\n\
<div class=\"search-stage\">\n"
    );

    let filters: [(&str, &str, usize); 8] = [
        ("all", "All", total),
        ("dos", "Dossiers", data.tools.len()),
        ("adr", "ADRs", data.adr_docs.len()),
        ("spc", "Specs", data.specs_docs.len()),
        (
            "gui",
            "Guides &amp; Principles",
            data.guide_docs.len() + data.principles_docs.len(),
        ),
        ("fea", "Features", data.feature_docs.len()),
        ("res", "Briefs", data.research_briefs.len()),
        ("pap", "Papers", data.catalog.papers.len()),
    ];
    for (idx, (code, _, _)) in filters.iter().enumerate() {
        let checked = if idx == 0 { " checked" } else { "" };
        s.push_str(&format!(
            "<input class=\"filter-input\" type=\"radio\" name=\"sk\" id=\"sk-{code}\"{checked}>"
        ));
    }
    s.push_str("<div class=\"filter-bar\">");
    for (code, label, count) in filters {
        s.push_str(&format!(
            "<label class=\"filter-pill\" for=\"sk-{code}\">{label} ({count})</label>"
        ));
    }
    s.push_str("</div>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Kind</th><th>Title</th><th>Summary</th></tr></thead><tbody>\n");

    let mut seen_letters = std::collections::BTreeSet::new();
    for e in &entries {
        let row_id = e
            .title
            .chars()
            .find(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_lowercase())
            .filter(|c| seen_letters.insert(*c))
            .map(|c| format!(" id=\"letter-{c}\""))
            .unwrap_or_default();
        let rel = if e.external {
            " rel=\"noopener noreferrer\""
        } else {
            ""
        };
        s.push_str(&format!(
            "<tr{row_id} data-k=\"{}\"><td><span class=\"status-pill {}\">{}</span></td><td><a href=\"{}\"{rel}>{}</a></td><td>{}</td></tr>\n",
            e.kind_code,
            e.pill_class,
            e.kind_label,
            html_escape(&e.href),
            html_escape(&e.title),
            html_escape(&e.meta)
        ));
    }
    s.push_str("</tbody></table></div>\n");
    s.push_str("<div class=\"tools-match-bar\"><span>Showing <span class=\"search-match-val\"></span> items &middot; Press Ctrl+F or Cmd+F to filter</span><nav class=\"az-strip\" aria-label=\"Jump by letter\">");
    for ch in seen_letters {
        s.push_str(&format!(
            "<a class=\"az-link\" href=\"#letter-{ch}\">{}</a>",
            ch.to_ascii_uppercase()
        ));
    }
    s.push_str("</nav></div>\n</div>\n");
    s
}

fn render_tools_table_indexed(
    rows: &[ToolRow],
    resolver: &UrlResolver,
    link_mode: DossierLinkMode,
    emit_anchors: bool,
) -> (String, Vec<char>) {
    let mut s = String::from(
        "<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Tool</th><th>Verdict</th><th>Track</th><th>Frameworks</th><th>License</th><th>Dossier</th></tr></thead><tbody>\n",
    );
    let mut seen_letters = std::collections::BTreeSet::new();
    for r in rows {
        let pill = match r.verdict_code {
            "sup" => "status-pill--accent",
            "fnd" => "status-pill--info",
            "int" => "status-pill--ok",
            _ => "status-pill--danger",
        };
        let (href, label) = match link_mode {
            DossierLinkMode::GitHub => (
                format!(
                    "https://github.com/SharbhDev/sharbh/blob/main/{}",
                    r.dossier_path
                ),
                "README",
            ),
            DossierLinkMode::LocalAudit => {
                (resolver.href(&format!("/audit/{}/", r.slug)), "Dossier")
            }
            DossierLinkMode::LocalTools => {
                (resolver.href(&format!("/tools/{}/", r.slug)), "Dossier")
            }
        };
        let row_id = if emit_anchors {
            r.slug
                .chars()
                .find(|c| c.is_ascii_alphabetic())
                .map(|c| c.to_ascii_lowercase())
                .filter(|c| seen_letters.insert(*c))
                .map(|c| format!(" id=\"letter-{c}\""))
                .unwrap_or_default()
        } else {
            String::new()
        };
        s.push_str(&format!(
            "<tr{row_id} data-v=\"{}\" data-t=\"{}\"><td>{}</td><td><span class=\"status-pill {pill}\">{}</span></td><td>{}</td><td class=\"nowrap\">{}/6</td><td>{}</td><td><a href=\"{}\">{label}</a></td></tr>\n",
            r.verdict_code,
            r.subtrack_id,
            html_escape(&r.name),
            html_escape(&r.verdict),
            html_escape(r.subtrack_id),
            r.framework_count,
            html_escape(&r.license),
            html_escape(&href)
        ));
    }
    s.push_str("</tbody></table></div>\n");
    (s, seen_letters.into_iter().collect())
}

fn insert_facet_pages(
    data: &SiteData,
    target: SiteTarget,
    resolver: &UrlResolver,
    git_sha: &str,
    prefix: &str,
    link_mode: DossierLinkMode,
    pages: &mut BTreeMap<String, String>,
) {
    let ctx = ShellCtx {
        target,
        resolver,
        data,
        git_sha,
    };
    for (tier_slug, code, label) in [
        ("supersede", "sup", "Supersede"),
        ("foundation", "fnd", "Foundation"),
        ("interop", "int", "Interop"),
        ("disqualified", "dis", "Disqualified"),
    ] {
        let filtered: Vec<ToolRow> = data
            .tools
            .iter()
            .filter(|t| t.verdict_code == code)
            .cloned()
            .collect();
        let route = format!("{prefix}/verdict/{tier_slug}/");
        let title = format!("{label} Tools — Clean-Room Verdict");
        let desc = format!(
            "All {} tools classified as {label} in the Sharbh clean-room audit.",
            filtered.len()
        );
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">All Tools</a> / {label}</p>\n<h1>{label} Tools ({})</h1>\n{}",
            resolver.href(&format!("{prefix}/")),
            filtered.len(),
            render_tools_table(&filtered, resolver, link_mode)
        );
        pages.insert(
            route.clone(),
            page_shell(&ctx, &route, &title, &desc, &body),
        );
    }
    for (id, label) in SUBTRACK_DEFS {
        let filtered: Vec<ToolRow> = data
            .tools
            .iter()
            .filter(|t| t.subtrack_id == *id)
            .cloned()
            .collect();
        let route = format!("{prefix}/track/{id}/");
        let title = format!("{label} — Tool Sub-Track");
        let desc = format!(
            "All {} tools in Sharbh clean-room sub-track {label}.",
            filtered.len()
        );
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">All Tools</a> / {}</p>\n<h1>{} ({} Tools)</h1>\n{}",
            resolver.href(&format!("{prefix}/")),
            html_escape(label),
            html_escape(label),
            filtered.len(),
            render_tools_table(&filtered, resolver, link_mode)
        );
        pages.insert(
            route.clone(),
            page_shell(&ctx, &route, &title, &desc, &body),
        );
    }
}

fn render_dossier_framework_header(toc: &[TocItem], md: &str, gtm_guide_href: &str) -> String {
    let mut swot_slug: Option<&str> = None;
    let mut stride_slug: Option<&str> = None;
    let mut tco_slug: Option<&str> = None;
    let mut jtbd_slug: Option<&str> = None;
    let mut fmea_slug: Option<&str> = None;
    let mut gtm_slug: Option<&str> = None;

    for item in toc {
        if item.level != 2 {
            continue;
        }
        let lower = item.text.to_ascii_lowercase();
        if swot_slug.is_none() && lower.contains("swot") {
            swot_slug = Some(&item.slug);
        }
        if stride_slug.is_none() && (lower.contains("stride") || lower.contains("threat model")) {
            stride_slug = Some(&item.slug);
        }
        if tco_slug.is_none()
            && (lower.contains("competitive positioning")
                || lower.contains("unit economics")
                || lower.contains("tco"))
        {
            tco_slug = Some(&item.slug);
        }
        if jtbd_slug.is_none()
            && (lower.contains("jobs-to-be-done")
                || lower.contains("jtbd")
                || lower.contains("switching cost")
                || lower.contains("personas"))
        {
            jtbd_slug = Some(&item.slug);
        }
        if fmea_slug.is_none()
            && (lower.contains("failure-mode")
                || lower.contains("failure mode")
                || lower.contains("fmea")
                || lower.contains("risk matrix"))
        {
            fmea_slug = Some(&item.slug);
        }
        if gtm_slug.is_none()
            && (lower.contains("go-to-market")
                || lower.contains("gtm strategy")
                || lower.contains("gtm"))
        {
            gtm_slug = Some(&item.slug);
        }
    }

    let matched = [
        ("SWOT", swot_slug),
        ("STRIDE", stride_slug),
        ("TCO", tco_slug),
        ("JTBD", jtbd_slug),
        ("FMEA", fmea_slug),
        ("GTM", gtm_slug),
    ];
    let count = matched.iter().filter(|(_, s)| s.is_some()).count();
    let count_pill = if count == 6 {
        "status-pill--ok"
    } else {
        "status-pill--warn"
    };

    let mut out = format!(
        "<div class=\"framework-strip\" aria-label=\"Strategic frameworks\">\
<span class=\"status-pill {count_pill}\">{count}/6 Frameworks</span>"
    );
    for (label, slug) in matched {
        if let Some(s) = slug {
            out.push_str(&format!(
                "<a class=\"badge-pill framework-pill\" href=\"#{}\">{label}</a>",
                html_escape(s)
            ));
        }
    }
    out.push_str("</div>\n");

    if let Some(slug) = gtm_slug {
        let gtm = extract_gtm_summary(md);
        out.push_str("<aside class=\"gtm-callout\" aria-label=\"Go-to-Market summary\">\n");
        out.push_str("<div class=\"gtm-callout-head\">GO-TO-MARKET (GTM) SUMMARY</div>\n");
        if gtm.icp_or_positioning.is_some() || gtm.counter_playbook.is_some() {
            out.push_str("<ul class=\"gtm-callout-list\">");
            if let Some(pos) = gtm.icp_or_positioning {
                out.push_str(&format!(
                    "<li><strong>Positioning:</strong> {}</li>",
                    html_escape(&pos)
                ));
            }
            if let Some(counter) = gtm.counter_playbook {
                out.push_str(&format!(
                    "<li><strong>Sharbh Counter-GTM:</strong> {}</li>",
                    html_escape(&counter)
                ));
            }
            out.push_str("</ul>\n");
        }
        out.push_str(&format!(
            "<div class=\"gtm-callout-links\">\
<a href=\"#{}\">Read full GTM section</a>\
<a href=\"{}\">Master GTM Strategy {}</a>\
</div>\n</aside>\n",
            html_escape(slug),
            html_escape(gtm_guide_href),
            icon("arrow-right"),
        ));
    }
    out
}

fn emit_audit_dossiers(
    ctx: &ShellCtx<'_>,
    data: &SiteData,
    route_map: &BTreeMap<String, String>,
    prefix: &str,
    gtm_guide_route: &str,
    pages: &mut BTreeMap<String, String>,
) -> Result<(), SiteError> {
    let resolver = ctx.resolver;
    let gtm_guide_href = resolver.href(gtm_guide_route);
    let index_label = if prefix == "/tools" { "Tools" } else { "Audit" };
    for tool in &data.tools {
        let path = data.repo_root.join(&tool.dossier_path);
        let is_regular = fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
        if !is_regular {
            continue;
        }
        let md = crate::read_regular_utf8_capped(&path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
        let src_dir = Path::new(&tool.dossier_path)
            .parent()
            .and_then(Path::to_str)
            .unwrap_or("dossiers");
        let rendered = render_markdown_doc_with_assets(
            &md,
            &resolver.base_path,
            Some(src_dir),
            route_map,
            &resolver.asset_versions,
        );
        let pill = match tool.verdict_code {
            "sup" => "status-pill--accent",
            "fnd" => "status-pill--info",
            "int" => "status-pill--ok",
            _ => "status-pill--danger",
        };
        let framework_header = render_dossier_framework_header(&rendered.toc, &md, &gtm_guide_href);
        let route = format!("{prefix}/{}/", tool.slug);
        let desc = format!(
            "Clean-room audit dossier for {} ({}, {}).",
            tool.name, tool.verdict, tool.license
        );
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">{index_label}</a> / {}</p>\n\
<article class=\"doc-article\">\n\
<div class=\"doc-meta-bar\">\
<span class=\"status-pill {pill}\">{}</span>\
<span class=\"badge-pill\">{}</span>\
<span class=\"badge-pill\">{}</span>\
<span>{} min read</span>\
<span>Source: <a href=\"https://github.com/SharbhDev/sharbh/blob/main/{}\"><code>{}</code></a></span>\
</div>\n{framework_header}{}\n</article>\n",
            resolver.href("/"),
            resolver.href(&format!("{prefix}/")),
            html_escape(&tool.name),
            html_escape(&tool.verdict),
            html_escape(tool.subtrack_label),
            html_escape(&tool.license),
            rendered.read_minutes,
            html_escape(&tool.dossier_path),
            html_escape(&tool.dossier_path),
            rendered.html
        );
        pages.insert(
            route.clone(),
            page_shell_compact(ctx, &route, &tool.name, &desc, &body),
        );
    }
    Ok(())
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn rfc2822_date(iso: &str) -> Option<String> {
    let mut parts = iso.trim().split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: usize = parts.next()?.parse().ok()?;
    let day: i32 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const OFFSETS: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let y = if month < 3 { year - 1 } else { year };
    let dow = ((y + y / 4 - y / 100 + y / 400 + OFFSETS[month - 1] + day).rem_euclid(7)) as usize;
    Some(format!(
        "{}, {:02} {} {:04} 00:00:00 +0000",
        DAYS[dow],
        day,
        MONTHS[month - 1],
        year
    ))
}

fn render_changelog_rss(changelog_md: &str, resolver: &UrlResolver, version: &str) -> String {
    let mut sections: Vec<(String, Option<String>, String)> = Vec::new();
    let mut cur_title: Option<String> = None;
    let mut cur_date: Option<String> = None;
    let mut cur_body = String::new();
    for line in changelog_md.lines() {
        if let Some(heading) = line.strip_prefix("## [") {
            if let Some(t) = cur_title.take() {
                sections.push((t, cur_date.take(), std::mem::take(&mut cur_body)));
            }
            let title = format!("[{heading}");
            let date = heading
                .split_once("] - ")
                .map(|(_, d)| d.trim().to_owned())
                .filter(|d| d.len() == 10);
            cur_title = Some(title);
            cur_date = date;
        } else if cur_title.is_some() {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    if let Some(t) = cur_title {
        sections.push((t, cur_date, cur_body));
    }

    let site_url = resolver.canonical("/");
    let changelog_url = "https://github.com/SharbhDev/sharbh/blob/main/CHANGELOG.md";
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<rss version=\"2.0\">\n\
  <channel>\n\
    <title>Sharbh Changelog (v{})</title>\n\
    <link>{}</link>\n\
    <description>Sharbh releases and repository changes.</description>\n",
        xml_escape(version),
        xml_escape(&site_url)
    );
    for (idx, (title, date_opt, body)) in sections.iter().enumerate() {
        let trimmed = body.trim();
        let desc: String = if trimmed.chars().count() > 1200 {
            let prefix: String = trimmed.chars().take(1197).collect();
            format!("{prefix}...")
        } else {
            trimmed.to_owned()
        };
        let guid = format!("sharbh-changelog-{idx}-{}", title.replace(' ', "-"));
        xml.push_str("    <item>\n");
        xml.push_str(&format!("      <title>{}</title>\n", xml_escape(title)));
        xml.push_str(&format!(
            "      <link>{}</link>\n",
            xml_escape(changelog_url)
        ));
        xml.push_str(&format!(
            "      <guid isPermaLink=\"false\">{}</guid>\n",
            xml_escape(&guid)
        ));
        if let Some(d) = date_opt.as_deref().and_then(rfc2822_date) {
            xml.push_str(&format!("      <pubDate>{d}</pubDate>\n"));
        }
        xml.push_str(&format!(
            "      <description>{}</description>\n",
            xml_escape(&desc)
        ));
        xml.push_str("    </item>\n");
    }
    xml.push_str("  </channel>\n</rss>\n");
    xml
}

fn format_epistemic_label(tier: &str) -> &'static str {
    match tier {
        "shipped_001" => "Shipped 0.0.1",
        "target_budget" => "Target Budget",
        "target_model_pre_revenue" => "Target Model — Pre-Revenue",
        "product_concept" => "Product Concept",
        "gated_rd" => "Gated R&D",
        _ => "Target Model",
    }
}

fn resolve_pitch_fact(key: &str, data: &SiteData, git_sha: &str) -> (&'static str, String) {
    match key {
        "facts.version" => ("Version", data.facts.version.clone()),
        "facts.dossier_count" => ("Tool Audits", data.facts.dossiers.total.to_string()),
        "facts.adr_count" => ("ADRs", data.facts.adrs.len().to_string()),
        "facts.paper_count" => ("Papers", data.facts.paper_count.to_string()),
        "facts.crate_total" => ("Planned Crates", data.facts.roadmap.total.to_string()),
        "facts.git_sha" => ("Snapshot", git_sha.chars().take(7).collect::<String>()),
        _ => ("Metric", "N/A".to_owned()),
    }
}

fn render_investors_page(
    deck: &crate::ingest::PitchDeck,
    data: &SiteData,
    resolver: &UrlResolver,
    git_sha: &str,
) -> String {
    use crate::nx::{
        NxAccordionItem, NxBadge, NxBentoCard, NxCompare, NxCompareRow, NxFlow, NxFlowNode,
        NxGauge, NxIslandCta, NxPopover, NxStep, NxStepper, NxTone, render_accordion, render_bento,
        render_compare, render_flow, render_gauges, render_island_cta, render_popover,
        render_stepper,
    };

    let arrow = icon("arrow-right");
    let contain_href = resolver.href("/contain/");
    let proof_href = resolver.href("/docs/guides/proof/");
    let benchmarks_href = resolver.href("/benchmarks/");
    let diligence_href = resolver.href("/docs/guides/diligence/");
    let pilot_href = resolver.href("/docs/guides/pilot/");
    let faq_href = resolver.href("/docs/guides/faq/");
    let studio_href = resolver.href("/learn/studio/");
    let arch_href = resolver.href("/docs/guides/architecture/");
    let tools_href = resolver.href("/tools/");
    let adr19_href = resolver.href("/docs/adr/0019-licensing/");

    let core_crates_body = format!(
        "{} Core Crates · 0 Track-B Edges",
        data.workspace_crate_count
    );
    let rigor_body = format!(
        "{} Audits · {} Verified Papers",
        data.facts.dossiers.total, data.facts.paper_count
    );
    let adrs_foot = format!("{} Accepted ADRs", data.facts.adrs.len());
    let telemetry_bento = render_bento(&[
        NxBentoCard {
            span: 3,
            eyebrow: "90% Act-1 Core",
            title: "Pure-Rust Runtime",
            body: &core_crates_body,
            foot: Some("Inspect architecture"),
            href: Some(&arch_href),
            tone: Some(NxTone::Ok),
        },
        NxBentoCard {
            span: 3,
            eyebrow: "Epistemic Rigor",
            title: "Public Audit Ledger",
            body: &rigor_body,
            foot: Some(&adrs_foot),
            href: Some(&tools_href),
            tone: Some(NxTone::Info),
        },
        NxBentoCard {
            span: 3,
            eyebrow: "Sole Apache-2.0",
            title: "Zero CLA · Zero DRM",
            body: "No relicensing CLA and zero runtime entitlement checks across all crates.",
            foot: Some("Read ADR-0019"),
            href: Some(&adr19_href),
            tone: Some(NxTone::Accent),
        },
        NxBentoCard {
            span: 3,
            eyebrow: "Offline Proof",
            title: "4-Layer Containment",
            body: "Signed DSSE bundles prove zero leaked bytes with no vendor cloud.",
            foot: Some("Open Attack vs. Contain"),
            href: Some(&contain_href),
            tone: Some(NxTone::Warn),
        },
    ]);

    let pop_ssh = render_popover(&NxPopover {
        id: "pop-inv-ssh",
        trigger_label: "Verify SSH Key",
        title: "Verify Signed Release Checksums",
        body: "Verify pitch deck archives and release checksums offline using the pinned repository signer file.",
        code: Some(
            "ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@sharbh -n file -s SHA256SUMS.sig < SHA256SUMS",
        ),
        link_href: Some(&diligence_href),
        link_label: Some("Open 90-Second Diligence"),
    });
    let pop_cedar = render_popover(&NxPopover {
        id: "pop-inv-cedar",
        trigger_label: "Inspect Cedar Rule",
        title: "Fail-Closed Containment Policy",
        body: "A single forbid rule overrides every permit rule before any child process spawns or secret proxy opens.",
        code: Some(
            "forbid (principal, action, resource) when { context.axes.sandboxTier == \"Tier3WorktreeOnly\" && !context.hasVerifiedTier3Override };",
        ),
        link_href: Some(&studio_href),
        link_label: Some("Launch Cedar Policy Studio"),
    });

    let mut out = String::new();
    out.push_str(&format!(
        "<section class=\"pitch-hero-band\" aria-label=\"Investor Thesis Overview\">\n\
<div class=\"pitch-hero-copy\">\n\
<div class=\"eyebrow\">SHARBH TRINITY &middot; INFORMATIONAL THESIS &middot; v{}</div>\n\
<h1 class=\"clip-title\"><span class=\"gradient-text\">One Local-First Rust Runtime to Isolate Code Agents</span></h1>\n\
<p class=\"pitch-hero-lead\">Wrap existing coding agents behind a fail-closed Cedar policy proxy and OS sandbox first. Expand into a single pure-Rust workspace with zero Docker, zero vendor accounts, and zero leaked secrets.</p>\n\
<div class=\"pitch-hero-pills\">\
<span class=\"status-pill status-pill--ok\">v{}</span>\
<span class=\"badge-pill\">{} Core Crates</span>\
<span class=\"badge-pill\">{} Tool Audits</span>\
<span class=\"badge-pill\">{} Papers</span>\
<span class=\"badge-pill\">Apache-2.0</span>\
<span class=\"badge-pill\">0 B JS</span>\
</div>\n\
<div class=\"btn-row pitch-hero-cta\">\
<a class=\"btn btn-primary\" href=\"#walkthrough\">Watch 2-Min Walkthrough {arrow}</a>\
<a class=\"btn\" href=\"#vision\">Explore 10-Slide Deck</a>\
<a class=\"btn\" href=\"{}\">Launch Cedar Policy Studio</a>\
<a class=\"btn\" href=\"{}\">90-Second Diligence</a>\
</div>\n\
</div>\n\
<div class=\"pitch-hero-console\">\n\
<div class=\"forge-beam\">\n\
<div class=\"pitch-console-card\">\n\
<div class=\"pitch-console-head\"><span class=\"status-pill status-pill--ok\">90-SEC PROOF &middot; OFFLINE</span><span class=\"pitch-console-meta\">Apache-2.0 &middot; 0 Track-B Edges</span></div>\n\
<div class=\"term-cinema\">\n\
<span class=\"tc-line\"><span class=\"syn-fn\">$ srx</span> scan --path .</span>\n\
<span class=\"tc-line\"><span class=\"syn-fn\">$ srx</span> verify drill --keep-evidence ./proof</span>\n\
<span class=\"tc-line\"><span class=\"syn-fn\">$ cargo</span> xtask docs check &amp;&amp; <span class=\"syn-fn\">cargo</span> xtask validate</span>\n\
<span class=\"tc-line tc-dim\"># Signed DSSE · Landlock/Seatbelt · Cedar v4</span>\n\
<span class=\"tc-line tc-ok\">[VERIFIED] canary_leaked_bytes=0 · 0 Track-B edges · Apache-2.0</span>\n\
</div>\n\
<div class=\"pitch-console-actions\">{pop_ssh}{pop_cedar}</div>\n\
</div>\n\
</div>\n\
</div>\n\
</section>\n\
<div class=\"pitch-banner\" role=\"note\">\n\
<p><strong>Notice:</strong> {}</p>\n\
<p class=\"pitch-legal\"><strong>Legal Scope Note:</strong> {}</p>\n\
</div>\n\
<section class=\"pitch-section nx-section\" aria-label=\"Live Repository Proof Strip\">\n\
{telemetry_bento}\n\
</section>\n\
<input id=\"memo-toggle\" class=\"pitch-memo-toggle\" type=\"checkbox\">\n\
<input id=\"tier-all\" class=\"pitch-filter-radio\" type=\"radio\" name=\"pitch-tier\" checked>\n\
<input id=\"tier-shipped\" class=\"pitch-filter-radio\" type=\"radio\" name=\"pitch-tier\">\n\
<input id=\"tier-arch\" class=\"pitch-filter-radio\" type=\"radio\" name=\"pitch-tier\">\n\
<input id=\"tier-model\" class=\"pitch-filter-radio\" type=\"radio\" name=\"pitch-tier\">\n\
<input id=\"tier-labs\" class=\"pitch-filter-radio\" type=\"radio\" name=\"pitch-tier\">\n\
<div class=\"pitch-controls\">\n\
<div class=\"pitch-actions\">\n\
<label class=\"pitch-toggle-label\" for=\"memo-toggle\">Memo &amp; 16:9 Print View</label>\n",
        html_escape(&data.facts.version),
        html_escape(&data.facts.version),
        data.workspace_crate_count,
        data.facts.dossiers.total,
        data.facts.paper_count,
        html_escape(&studio_href),
        html_escape(&diligence_href),
        html_escape(&deck.disclaimer),
        html_escape(&deck.legal_scope_note),
    ));
    if data.pitch_release.is_some() {
        out.push_str("<a class=\"pitch-jump-link\" href=\"#walkthrough\">Walkthrough</a>\n");
    }
    out.push_str("<a class=\"pitch-jump-link\" href=\"#vision\">Slides</a>\n");
    out.push_str(
        "</div>\n\
<div class=\"pitch-filter-group\" role=\"group\" aria-label=\"Filter slides by provenance\">\
<label class=\"pitch-filter-pill\" for=\"tier-all\">All 10</label>\
<label class=\"pitch-filter-pill\" for=\"tier-shipped\">Shipped</label>\
<label class=\"pitch-filter-pill\" for=\"tier-arch\">Architecture</label>\
<label class=\"pitch-filter-pill\" for=\"tier-model\">Target Model</label>\
<label class=\"pitch-filter-pill\" for=\"tier-labs\">Labs</label>\
</div>\n\
<nav class=\"pitch-nav-links\" aria-label=\"Slides\">",
    );
    for (idx, slide) in deck.slides.iter().enumerate() {
        out.push_str(&format!(
            "<a href=\"#{}\" title=\"{}\">{:02}</a>",
            html_escape(&slide.id),
            html_escape(&slide.title),
            idx + 1,
        ));
    }
    out.push_str("</nav>\n</div>\n");

    if let Some(rel) = data.pitch_release.as_ref() {
        let base_rel = format!(
            "https://github.com/SharbhDev/sharbh/releases/download/{}",
            html_escape(&rel.tag)
        );
        out.push_str(&format!(
            "<section id=\"walkthrough\" class=\"pitch-downloads\" aria-label=\"Downloads and Walkthrough\">\n\
<h2>Downloads &amp; Walkthrough</h2>\n\
<p class=\"prose\">Signed release <code>{}</code> (<code>SHA256SUMS</code> digest <code>{}</code>):</p>\n\
<ul class=\"pitch-download-links\">\n\
<li><a href=\"{base_rel}/{}\">PowerPoint Deck (.pptx)</a></li>\n\
<li><a href=\"{base_rel}/{}\">Standalone Tagged PDF (.pdf)</a></li>\n\
<li><a href=\"{base_rel}/SHA256SUMS\">SHA256SUMS</a></li>\n\
<li><a href=\"{base_rel}/SHA256SUMS.sig\">SHA256SUMS.sig</a></li>\n\
</ul>\n",
            html_escape(&rel.tag),
            html_escape(&rel.sha256sums_digest[..12]),
            html_escape(&rel.pptx_file),
            html_escape(&rel.pdf_file),
        ));
        if let Some(src) = rel.narration_source.as_deref() {
            out.push_str(&format!(
                "<p class=\"pitch-legal\"><strong>Audio provenance:</strong> {}.</p>\n",
                html_escape(src),
            ));
        }
        let staged_path = |name: &str| -> Option<String> {
            let key = format!("pitch/media/{name}");
            if resolver.asset_versions.contains_key(&key) {
                Some(resolver.href(&format!("/assets/{key}")))
            } else {
                None
            }
        };
        if let (Some(mp4_name), Some(poster_name), Some(vtt_name)) = (
            rel.video_mp4.as_deref(),
            rel.poster_png.as_deref(),
            rel.captions_vtt.as_deref(),
        ) && let (Some(mp4_href), Some(poster_href), Some(vtt_href)) = (
            staged_path(mp4_name),
            staged_path(poster_name),
            staged_path(vtt_name),
        ) {
            out.push_str(&format!(
                "<figure class=\"pitch-media\">\n\
<video class=\"pitch-video\" controls preload=\"none\" poster=\"{}\">\n\
<source src=\"{}\" type=\"video/mp4\">\n\
<track kind=\"captions\" src=\"{}\" srclang=\"en\" label=\"English\" default>\n\
</video>\n\
</figure>\n",
                html_escape(&poster_href),
                html_escape(&mp4_href),
                html_escape(&vtt_href),
            ));
        }
        if let (Some(m4a_name), Some(opus_name)) =
            (rel.audio_m4a.as_deref(), rel.audio_opus.as_deref())
            && let (Some(m4a_href), Some(opus_href)) =
                (staged_path(m4a_name), staged_path(opus_name))
        {
            out.push_str(&format!(
                "<div class=\"pitch-media\">\n\
<audio class=\"pitch-audio\" controls preload=\"none\">\n\
<source src=\"{}\" type=\"audio/mp4\">\n\
<source src=\"{}\" type=\"audio/ogg; codecs=opus\">\n\
</audio>\n\
</div>\n",
                html_escape(&m4a_href),
                html_escape(&opus_href),
            ));
        }
        out.push_str("</section>\n");
    }

    let compare = render_compare(&NxCompare {
        id: "inv-compare",
        baseline_name: "Electron + Docker Baseline",
        native_name: "Sharbh Target Budget",
        rows: &[
            NxCompareRow {
                metric: "Desktop Idle RAM (Target)",
                baseline_label: "741-2,397 MiB",
                baseline_pct: 95,
                native_label: "<= 180 MiB",
                native_pct: 18,
                delta: "Target <= 24%",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Daemon + Sandbox RAM (Target)",
                baseline_label: "400+ MiB Container",
                baseline_pct: 88,
                native_label: "<= 35 MiB Native",
                native_pct: 12,
                delta: "Zero Docker",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Credential Exposure",
                baseline_label: "Raw Env Keys",
                baseline_pct: 92,
                native_label: "Host Proxy · 0 Keys",
                native_pct: 5,
                delta: "Isolated",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Policy Enforcement",
                baseline_label: "Prompt Rules",
                baseline_pct: 78,
                native_label: "Fail-Closed Cedar",
                native_pct: 100,
                delta: "Pre-Spawn",
                tone: NxTone::Info,
            },
            NxCompareRow {
                metric: "CLI Cold Start (Target)",
                baseline_label: "800-2,000 ms",
                baseline_pct: 85,
                native_label: "<= 50 ms",
                native_pct: 10,
                delta: "Instant",
                tone: NxTone::Accent,
            },
        ],
        evidence_summary: Some("Provenance: Target Budgets (Pre-Release)"),
        evidence_body: Some(
            "Baseline Electron ranges come from public desktop measurements. Sharbh runtime numbers remain pre-release target budgets until M1 and M2 emit signed receipts on /benchmarks/.",
        ),
    });

    let gauges = render_gauges(&[
        NxGauge {
            value: "0 B",
            label: "JS on Thesis Page",
            status: "Measured",
            pct: 100,
            tone: NxTone::Ok,
            aria_label: "Zero bytes of JavaScript on the investors page",
        },
        NxGauge {
            value: "0",
            label: "Track-B Cargo Edges",
            status: "CI Blocked",
            pct: 100,
            tone: NxTone::Ok,
            aria_label: "Zero Cargo dependency edges from Track A to Track B",
        },
        NxGauge {
            value: "90/10",
            label: "Core vs. Labs Split",
            status: "Governance",
            pct: 90,
            tone: NxTone::Accent,
            aria_label: "90 percent Act-1 Sharbh core and 10 percent Act-2 Labs",
        },
        NxGauge {
            value: "4-Layer",
            label: "Containment Drill",
            status: "Offline Proof",
            pct: 100,
            tone: NxTone::Info,
            aria_label: "Four-layer offline containment proof drill",
        },
    ]);

    let arch_flow = render_flow(&NxFlow {
        id: "inv-arch-flow",
        aria_label: "Sharbh containment architecture pipeline",
        nodes: &[
            NxFlowNode {
                id: "inv-af-1",
                eyebrow: "01 Agent Call",
                title: "Wrap Existing CLIs",
                sub: "Claude · Codex · MCP",
                tone: NxTone::Info,
            },
            NxFlowNode {
                id: "inv-af-2",
                eyebrow: "02 Cedar Gate",
                title: "Fail-Closed Policy",
                sub: "Default-Deny Rules",
                tone: NxTone::Warn,
            },
            NxFlowNode {
                id: "inv-af-3",
                eyebrow: "03 OS Sandbox",
                title: "Zero Raw Secrets",
                sub: "Landlock · Seatbelt",
                tone: NxTone::Ok,
            },
            NxFlowNode {
                id: "inv-af-4",
                eyebrow: "04 Audit Proof",
                title: "Signed Evidence",
                sub: "in-toto DSSE",
                tone: NxTone::Accent,
            },
        ],
    });

    out.push_str(&format!(
        "<section id=\"benchmarks-compare\" class=\"pitch-section nx-section\" aria-label=\"Target Runtime Economics\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">TARGET ECONOMICS &amp; ARCHITECTURE</div><h2>Electron + Docker Baseline vs. Sharbh Target Budget</h2><p class=\"muted\">Toggle Split, Baseline, or Target to inspect pre-release memory, isolation, and latency budgets. Signed measurements publish at <a href=\"{}\">/benchmarks/</a>.</p></div></div>\n\
{arch_flow}\n{compare}\n{gauges}\n</section>\n",
        html_escape(&benchmarks_href),
    ));

    out.push_str("<div class=\"pitch-deck\">\n");

    let total = deck.slides.len();
    for (idx, slide) in deck.slides.iter().enumerate() {
        let visual_rel = slide
            .hero_visual
            .strip_prefix("assets/")
            .unwrap_or(&slide.hero_visual);
        let visual_src = resolver.asset(visual_rel);
        let visual_img_html = if let Some(stem) = visual_rel.strip_suffix(".svg") {
            let light_src = resolver.asset(&format!("{stem}-light.svg"));
            format!(
                "<img class=\"pitch-visual svg-dark\" src=\"{}\" width=\"1280\" height=\"720\" alt=\"{}\" loading=\"lazy\">\n\
<img class=\"pitch-visual svg-light\" src=\"{}\" width=\"1280\" height=\"720\" alt=\"{}\" loading=\"lazy\">",
                html_escape(&visual_src),
                html_escape(&slide.hero_alt),
                html_escape(&light_src),
                html_escape(&slide.hero_alt),
            )
        } else {
            format!(
                "<img class=\"pitch-visual\" src=\"{}\" width=\"1280\" height=\"720\" alt=\"{}\" loading=\"lazy\">",
                html_escape(&visual_src),
                html_escape(&slide.hero_alt),
            )
        };
        let tier_label = format_epistemic_label(&slide.epistemic_tier);
        let slide_id_esc = html_escape(&slide.id);
        out.push_str(&format!(
            "<section id=\"{slide_id_esc}\" class=\"pitch-slide pitch-layout-{} pitch-slide--{}\">\n\
<div class=\"pitch-hero\">\n\
<div class=\"pitch-slide-meta\"><span>Slide {:02} / {:02}</span><a class=\"pitch-slide-anchor\" href=\"#{slide_id_esc}\" aria-label=\"Permalink to slide {:02}\">#{slide_id_esc}</a></div>\n\
<h2>{}</h2>\n\
<p class=\"pitch-lead\">{}</p>\n\
{visual_img_html}\n\
<ul class=\"pitch-bullets\">",
            html_escape(&slide.layout),
            html_escape(&slide.epistemic_tier),
            idx + 1,
            total,
            idx + 1,
            html_escape(&slide.title),
            html_escape(&slide.lead),
        ));
        for b in &slide.bullets {
            out.push_str(&format!("<li>{}</li>", html_escape(b)));
        }
        out.push_str("</ul>\n");
        if !slide.diligence_refs.is_empty() {
            out.push_str(
                "<details class=\"pitch-diligence\"><summary>Diligence References</summary><ul>",
            );
            for r in &slide.diligence_refs {
                out.push_str(&format!(
                    "<li><a href=\"{}\">{}</a></li>",
                    html_escape(&resolver.href(&r.href)),
                    html_escape(&r.label),
                ));
            }
            out.push_str("</ul></details>\n");
        }
        out.push_str(&format!(
            "</div>\n<aside class=\"pitch-rail\" aria-label=\"Provenance Rail\">\n\
<p class=\"pitch-rail-title\">Provenance Rail</p>\n\
<span class=\"pitch-tier pitch-tier--{}\">{}</span>\n\
<ul class=\"pitch-facts\">",
            html_escape(&slide.epistemic_tier),
            html_escape(tier_label),
        ));
        for key in &slide.telemetry_refs {
            let (label, value) = resolve_pitch_fact(key, data, git_sha);
            out.push_str(&format!(
                "<li><span class=\"pitch-fact-label\">{}</span><span class=\"pitch-fact-value\">{}</span></li>",
                html_escape(label),
                html_escape(&value),
            ));
        }
        out.push_str("</ul>\n</aside>\n</section>\n");
    }

    out.push_str("</div>\n");

    let gate_stepper = render_stepper(&NxStepper {
        id: "inv-gates",
        aria_label: "Milestone proof gates from M0 to M4",
        steps: &[
            NxStep {
                label: "M0 Hygiene",
                eyebrow: "Gate 01 · Repo & Discovery",
                title: "Zero Drift and Early CISO Discovery",
                body: "Sync all specs, ADRs, and research citations automatically. Conduct 10 to 15 structured discovery interviews before locking commercial pricing.",
                code: Some("cargo xtask docs check && cargo xtask validate"),
                badges: &[
                    NxBadge {
                        label: "Active Now",
                        tone: NxTone::Ok,
                    },
                    NxBadge {
                        label: "0 Drift",
                        tone: NxTone::Info,
                    },
                ],
            },
            NxStep {
                label: "M1 CLI Pilot",
                eyebrow: "Gate 02 · Checkpoint 0C",
                title: "Standalone Cedar Proxy and Proof Drill",
                body: "Ship the headless CLI and TUI policy proxy wrapping existing agents. Emit verifiable 4-layer containment evidence with zero leaked bytes.",
                code: Some("srx verify drill --keep-evidence ./proof"),
                badges: &[
                    NxBadge {
                        label: "Target: >=10 Authors",
                        tone: NxTone::Accent,
                    },
                    NxBadge {
                        label: "Signed DSSE",
                        tone: NxTone::Info,
                    },
                ],
            },
            NxStep {
                label: "M2 v0.1.0 GA",
                eyebrow: "Gate 03 · Multi-Surface Release",
                title: "Measured Benchmarks and Pilot Demand",
                body: "Publish signed hook and desktop RSS receipts on /benchmarks/. Gate enterprise packaging on qualified CISO pilot requests.",
                code: Some("cargo xtask bench hooks --json"),
                badges: &[
                    NxBadge {
                        label: ">=5 Pilot Requests",
                        tone: NxTone::Warn,
                    },
                    NxBadge {
                        label: "Signed Receipts",
                        tone: NxTone::Ok,
                    },
                ],
            },
            NxStep {
                label: "M3/M4 Stop-Loss",
                eyebrow: "Gate 04 · Act-1 Pilots & Act-2 Labs",
                title: "Commercial Pilots and Track B Kill Switch",
                body: "Run customer-VPC pilots inside a separate private enterprise repository. Quarterly M4 hardware and model checks govern Shulni and Prangri independently.",
                code: Some("cargo xtask sn probe --require-hardware"),
                badges: &[
                    NxBadge {
                        label: "Tri-State Report",
                        tone: NxTone::Info,
                    },
                    NxBadge {
                        label: "ADR-0009 Rules",
                        tone: NxTone::Accent,
                    },
                ],
            },
        ],
    });

    out.push_str(&format!(
        "<section class=\"pitch-section nx-section\" aria-label=\"Milestone Proof Gates\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">FALSIFIABLE EXECUTION</div><h2>Milestone Proof Gates &amp; Stop-Loss Triggers</h2><p class=\"muted\">Every phase maps to a local command and a published pass or pivot threshold.</p></div></div>\n\
{gate_stepper}\n</section>\n"
    ));

    let island_cta = if resolver.island_assets.is_some() {
        render_island_cta(&NxIslandCta {
            eyebrow: "Interactive Proof Sandbox",
            title: "Test Live Cedar Policies in Your Browser",
            body: "Core investor pages ship 0 B JavaScript. Open the sandboxed Rust-WASM Policy Studio (script-src 'self' 'wasm-unsafe-eval', connect-src 'self') to test baseline containment rules live, or step through simulated attack traces.",
            primary_href: &studio_href,
            primary_label: "Launch Cedar Policy Studio",
            secondary_href: Some(&contain_href),
            secondary_label: Some("Attack vs. Contain Traces"),
            badges: &[
                NxBadge {
                    label: "SHA-256 SRI",
                    tone: NxTone::Ok,
                },
                NxBadge {
                    label: "0 Hz Idle",
                    tone: NxTone::Info,
                },
                NxBadge {
                    label: "Scoped CSP",
                    tone: NxTone::Accent,
                },
            ],
        })
    } else {
        render_island_cta(&NxIslandCta {
            eyebrow: "Zero-JS Proof Walkthrough",
            title: "Inspect Containment Traces (0 B JS)",
            body: "This build ships 0 B JavaScript and 0 B WebAssembly. Open the zero-JS Attack vs. Contain walkthrough to inspect Cedar policy decisions, or reproduce checks locally with cargo run -p srx -- demo --json.",
            primary_href: &contain_href,
            primary_label: "Open Attack vs. Contain",
            secondary_href: Some(&resolver.href("/docs/")),
            secondary_label: Some("Read Architecture Docs"),
            badges: &[
                NxBadge {
                    label: "0 B JS",
                    tone: NxTone::Ok,
                },
                NxBadge {
                    label: "0 B WASM",
                    tone: NxTone::Info,
                },
                NxBadge {
                    label: "Offline Proof",
                    tone: NxTone::Accent,
                },
            ],
        })
    };

    let faq = render_accordion(
        "inv-diligence-faq",
        &[
            NxAccordionItem {
                question: "How does Sharbh build a commercial moat under sole Apache-2.0?",
                answer: "Open-source runtime code stays perpetually forkable with zero CLA and zero runtime lockouts. Regulated enterprises pay for HSM-notarized air-gap builds, reachability-triaged VEX feeds, compliance crosswalks, SLA turnaround, legal indemnity, and source escrow inside a separate private enterprise repository.",
                open: true,
            },
            NxAccordionItem {
                question: "Why do three repositories exist in the Sharbh Trinity?",
                answer: "Act-1 Sharbh holds 90 percent of focus in stable Rust with zero Cargo dependency edges into Track B. Shulni (.sn) and Prangri (pn UI) sit in isolated 10 percent Sharbh Labs submodules behind public ADR-0009 stop-loss gates.",
                open: false,
            },
            NxAccordionItem {
                question: "How is solo-maintainer bus factor managed?",
                answer: "Automated cargo xtask checks keep builds reproducible without tribal knowledge. Enterprise contracts include source escrow, and revenue triggers a second-maintainer hire at three paid annual contracts.",
                open: false,
            },
            NxAccordionItem {
                question: "How can an evaluator verify claims in 90 seconds?",
                answer: "Clone SharbhDev/sharbh and run cargo xtask docs check, cargo xtask research check, cargo xtask track check, and cargo xtask validate. All checks execute offline with zero Node or Python toolchains.",
                open: false,
            },
            NxAccordionItem {
                question: "What stays in public Git vs. private off-Git review?",
                answer: "Public repos publish architecture, proof gates, and non-binding pre-revenue target models only. Legal memos, cap tables, instrument drafts, customer letters, and diligence files stay strictly off-Git under dual-counsel review.",
                open: false,
            },
        ],
    );

    let contain_href_esc = html_escape(&contain_href);
    let proof_href_esc = html_escape(&proof_href);
    let benchmarks_href_esc = html_escape(&benchmarks_href);
    let diligence_href_esc = html_escape(&diligence_href);
    let pilot_href_esc = html_escape(&pilot_href);
    let faq_href_esc = html_escape(&faq_href);

    let trinity_flow = render_flow(&NxFlow {
        id: "inv-trinity-flow",
        aria_label: "Sharbh Trinity 90/10 isolation governance pipeline",
        nodes: &[
            NxFlowNode {
                id: "inv-tf-1",
                eyebrow: "01 90% Core",
                title: "Sharbh ADE",
                sub: "Permanent Rust",
                tone: NxTone::Ok,
            },
            NxFlowNode {
                id: "inv-tf-2",
                eyebrow: "02 CI Wall",
                title: "K-INV-15 Guard",
                sub: "0 Track-B Edges",
                tone: NxTone::Info,
            },
            NxFlowNode {
                id: "inv-tf-3",
                eyebrow: "03 10% Labs",
                title: "Shulni & Prangri",
                sub: "Edge & Embedded",
                tone: NxTone::Accent,
            },
            NxFlowNode {
                id: "inv-tf-4",
                eyebrow: "04 Stop-Loss",
                title: "ADR-0009 Gates",
                sub: "Tri-State Proof",
                tone: NxTone::Warn,
            },
        ],
    });

    out.push_str(&format!(
        "<section class=\"pitch-section nx-section\" aria-label=\"Live Policy Studio\">\n{island_cta}\n</section>\n\
<section id=\"labs\" class=\"pitch-section\" aria-label=\"Sharbh Trinity Investor Briefs\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">SHARBH TRINITY &middot; CROSS-SITE BRIEFS</div><h2>Inspect All Three Investor Pages</h2></div></div>\n\
{trinity_flow}\n\
<div class=\"pitch-trinity-grid\">\n\
<article class=\"card card--active\"><div class=\"eyebrow\">90% ACT-1 CORE</div><h3>Sharbh (sr / srx)</h3><p class=\"muted\">Local-first pure-Rust runtime, Cedar policy proxy, and enterprise containment wedge.</p><a class=\"btn btn-sm\" href=\"#vision\">Viewing Active Deck</a></article>\n\
<article class=\"card\"><div class=\"eyebrow\">10% ACT-2 LABS</div><h3>Shulni (.sn)</h3><p class=\"muted\">Explicit-effect systems language emitting strict ISO C11 and WASI 0.3 for constrained boards and local AI.</p><a class=\"btn btn-sm\" href=\"https://shulni.dev/investors/\" rel=\"noopener noreferrer\">Open Shulni Brief {arrow}</a></article>\n\
<article class=\"card\"><div class=\"eyebrow\">10% ACT-2 LABS</div><h3>Prangri (pn UI)</h3><p class=\"muted\">Zero-bloat UI toolkit with 44-state contrast audits targeting 512 MiB SBCs and 120 Hz displays.</p><a class=\"btn btn-sm\" href=\"https://prangri.dev/investors/\" rel=\"noopener noreferrer\">Open Prangri Brief {arrow}</a></article>\n\
</div>\n</section>\n\
<section class=\"pitch-section nx-section\" aria-label=\"Diligence Questions\">\n\
<div class=\"section-head\"><div><div class=\"eyebrow\">DILIGENCE Q&amp;A</div><h2>Common Technical &amp; Governance Questions</h2></div></div>\n\
{faq}\n</section>\n\
<section class=\"pitch-contact\" aria-label=\"Technical Verification\">\n\
<h2>Technical Verification</h2>\n\
<p class=\"prose\">Run <code>srx scan --path .</code> to audit local agent exposure offline, run <code>srx wrap --dry-run -- claude</code> to preview fail-closed agent confinement, run <code>srx demo</code> for 4-layer containment proof, or follow the 90-second diligence checklist.</p>\n\
<p><a class=\"btn\" href=\"{contain_href_esc}\">Attack vs. Contain {arrow}</a> <a class=\"btn\" href=\"{proof_href_esc}\">Containment Proof {arrow}</a> <a class=\"btn\" href=\"{benchmarks_href_esc}\">Benchmarks {arrow}</a> <a class=\"btn\" href=\"{diligence_href_esc}\">90-Second Diligence {arrow}</a> <a class=\"btn\" href=\"{pilot_href_esc}\">15-Minute Pilot Kit {arrow}</a> <a class=\"btn\" href=\"{faq_href_esc}\">Enterprise FAQ {arrow}</a></p>\n\
</section>\n\
<section class=\"pitch-contact\">\n\
<h2>Contact</h2>\n\
<p class=\"prose\">Informational questions: <!--email_off--><code>{}</code><!--/email_off--> (plain text; zero forms, zero trackers). Do not send source code, API keys, or confidential data.</p>\n\
</section>\n",
        html_escape(&deck.contact_email),
    ));
    out
}

fn render_zed_delta_page(resolver: &UrlResolver, p: &DocPrefix, mode: BuildMode) -> String {
    let tools_href = html_escape(&resolver.href("/tools/"));
    let dossier_links = if mode == BuildMode::Full {
        let zed_dossier = html_escape(&resolver.href("/tools/zed/"));
        let delta_dossier = html_escape(&resolver.href("/tools/zed-delta/"));
        format!(
            "<a class=\"btn\" href=\"{zed_dossier}\">Zed Dossier</a> <a class=\"btn\" href=\"{delta_dossier}\">Zed Delta Dossier</a>"
        )
    } else {
        format!("<a class=\"btn\" href=\"{tools_href}\">Tool Explorer</a>")
    };
    let matrix_href = html_escape(&resolver.href("/matrix/"));
    let downloads_href = html_escape(&resolver.href("/downloads/"));
    let bench_href = html_escape(&resolver.href("/benchmarks/"));
    let freeze_href = html_escape(&resolver.href(&format!("{}/freeze/", p.features)));
    let migrate_zed_href = html_escape(&resolver.href("/migrate/zed/"));
    let zed_guide_href = html_escape(&resolver.href("/docs/guides/zed/"));
    format!(
        "<h1>Zed &amp; Zed Delta Parity</h1>\n\
<p class=\"prose\">Sharbh delivers clean-room <code>MIT</code>/<code>Apache-2.0</code> parity for both <strong>Zed Editor</strong> and <strong>Zed Delta</strong> (<code>DeltaDB</code>) with zero <code>GPL-3.0</code>/<code>AGPL-3.0</code> linkage and zero proprietary cloud dependency.</p>\n\
<h2>Parity Matrix</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Dimension</th><th>Zed (<code>v1.33.0</code>)</th><th>Zed Delta (<code>delta.dev</code>)</th><th>Sharbh (Clean-Room <code>Apache-2.0</code>/<code>MIT</code>)</th></tr></thead><tbody>\
<tr><td><strong>Views</strong></td><td>GPUI editor, splits, docks, palette</td><td>Thread-first rooms, virtual worktrees</td><td>GPUI Classic &amp; Delta views, <code>srx-tui</code> SSH TUI, <code>srx-web /delta</code>, TV kiosk</td></tr>\
<tr><td><strong>Workflows</strong></td><td>Tasks, DAP (<code>F4</code>), REPL, LSP, Git hunks</td><td>Live threads, Agent Blame, inline comments</td><td>Trust-gated tasks &amp; DAP, snippet expand, Inline Assistant, Edit Prediction, <code>DeltaLog</code></td></tr>\
<tr><td><strong>UI &amp; Styles</strong></td><td><code>ThemeFamily</code>, <code>players</code>, relative line numbers</td><td>GPU thread feed, embedded preview tab</td><td>22 Trinity + HC themes, Git gutter bars, EOL Agent Blame, peer cursors, <code>Rel#</code></td></tr>\
<tr><td><strong>UX &amp; Settings</strong></td><td><code>settings.json</code>, <code>keymap.json</code>, <code>debug.json</code></td><td>BYOK &amp; hosted model routing</td><td>Passive JSONC importers, tighten-only merge, Settings UI modal, status bar pills</td></tr>\
<tr><td><strong>CLI DX</strong></td><td><code>zed [path:line:col]</code>, <code>--diff</code>, <code>--wait</code></td><td><code>delta-claude</code> (<code>AGPL-3.0</code>)</td><td><code>srx [path:line:col]</code>, <code>srx zed import</code>, <code>srx delta audit</code>, <code>srx delta share</code></td></tr>\
<tr><td><strong>Provenance</strong></td><td>Buffer CRDT history</td><td>Closed proprietary <code>DeltaDB</code></td><td><code>DeltaLog</code> keyed by <code>ChangeId</code>, <code>patch_hash</code>, keyed prompt digests</td></tr>\
<tr><td><strong>Security</strong></td><td>Regex shell allowlist</td><td>Cloud Early Access ToS</td><td><code>Cedar</code> policy gates, <code>srx-sandbox</code>, tar escape block, cloud host refusal</td></tr>\
<tr><td><strong>Surfaces</strong></td><td>Desktop GUI, CLI</td><td>Desktop GUI, partial Web</td><td>6 surfaces: CLI, TUI, Desktop GPUI, IDE, zero-JS Web, Mobile/TV</td></tr>\
</tbody></table></div>\n\
<h2>Zero-Friction Migration Guide</h2>\n\
<details class=\"card\" open><summary><strong>1. Import and audit <code>.zed/</code> configs passively</strong></summary>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx zed import . --json</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx delta audit . --json</span></span></code></pre></div>\n\
<p class=\"prose\">Sharbh parses <code>settings.json</code>, <code>keymap.json</code>, <code>debug.json</code>, <code>snippets.json</code>, <code>tasks.json</code>, and <code>themes/*.json</code> as passive data only. Unsafe keys (<code>agent.always_allow_tool_actions</code>, <code>LD_PRELOAD</code>, <code>DYLD_*</code>, <code>telemetry</code>, <code>delta.dev</code>, and <code>zed.dev</code> URLs) are stripped and reported.</p>\n\
</details>\n\
<details class=\"card\"><summary><strong>2. Share self-hosted Delta threads</strong></summary>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx delta share thread-1 --relay https://relay.example.org</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx src/main.rs:42:5 --diff src/old.rs src/new.rs</span></span></code></pre></div>\n\
<p class=\"prose\">Links use <code>srx://thread/</code> with your self-hosted relay. Proprietary <code>delta.dev</code>, <code>zed.dev</code>, and <code>zed.industries</code> endpoints are refused.</p>\n\
</details>\n\
<h2>References</h2>\n\
<p><a class=\"btn\" href=\"{tools_href}\">Tool Explorer</a> <a class=\"btn\" href=\"{freeze_href}\">Feature Freeze (FF-155..FF-166, FF-204..FF-207)</a> {dossier_links} <a class=\"btn\" href=\"{migrate_zed_href}\">Migration Guide</a> <a class=\"btn\" href=\"{zed_guide_href}\">Design Guide</a> <a class=\"btn\" href=\"{matrix_href}\">Matrix</a> <a class=\"btn\" href=\"{bench_href}\">Benchmarks</a> <a class=\"btn\" href=\"{downloads_href}\">Downloads</a></p>\n"
    )
}

fn render_fonts_specimen_page(resolver: &UrlResolver, target: SiteTarget, p: &DocPrefix) -> String {
    let brand_href = match target {
        SiteTarget::Website => html_escape(&resolver.href("/brand/")),
        SiteTarget::GhPages => html_escape(&resolver.href(&format!("{}/brand/", p.guides))),
    };
    let brand_label = match target {
        SiteTarget::Website => "Brand Studio",
        SiteTarget::GhPages => "Brand Spec",
    };
    let guide_href = html_escape(&resolver.href(&format!("{}/fonts/", p.guides)));
    let arrow = icon("arrow-right");
    let eyebrow_icon = icon("palette");
    format!(
        "<div class=\"eyebrow\">{eyebrow_icon} CLEAN-ROOM APACHE-2.0 TYPOGRAPHY</div>\n\
<h1>Sharbh Nerd Font Live Specimen</h1>\n\
<p class=\"lead\">Interactive preview powered by pure HTML and CSS with zero scripts. Subsets compile in pure Rust to content-hashed WOFF 1.0 files under strict self-only content security headers.</p>\n\
<div class=\"btn-row\"><a class=\"btn\" href=\"{brand_href}\">{brand_label} {arrow}</a><a class=\"btn\" href=\"{guide_href}\">Font Guide {arrow}</a></div>\n\
<section class=\"font-lab\" aria-label=\"Live Font Controls\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-fam\" id=\"fl-fam-mono\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-fam\" id=\"fl-fam-strict\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-fam\" id=\"fl-fam-sans\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-reg\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-bold\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-it\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-bi\">\n\
<input class=\"font-opt\" type=\"checkbox\" id=\"fl-lig\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-15\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-19\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-24\">\n\
<div class=\"font-lab-controls\">\n\
<div class=\"font-lab-group\"><span class=\"font-lab-k\">Family</span><label class=\"filter-pill\" for=\"fl-fam-mono\">Mono</label><label class=\"filter-pill\" for=\"fl-fam-strict\">Strict Mono</label><label class=\"filter-pill\" for=\"fl-fam-sans\">UI Sans</label></div>\n\
<div class=\"font-lab-group\"><span class=\"font-lab-k\">Style</span><label class=\"filter-pill\" for=\"fl-st-reg\">Regular</label><label class=\"filter-pill\" for=\"fl-st-bold\">Bold</label><label class=\"filter-pill\" for=\"fl-st-it\">Italic</label><label class=\"filter-pill\" for=\"fl-st-bi\">Bold Italic</label></div>\n\
<div class=\"font-lab-group\"><span class=\"font-lab-k\">Size</span><label class=\"filter-pill\" for=\"fl-sz-15\">15 px</label><label class=\"filter-pill\" for=\"fl-sz-19\">19 px</label><label class=\"filter-pill\" for=\"fl-sz-24\">24 px</label></div>\n\
<div class=\"font-lab-group\"><label class=\"filter-pill\" for=\"fl-lig\">Ligatures (calt/liga)</label></div>\n\
</div>\n\
<div class=\"font-lab-stage\">\n\
<div class=\"font-lab-sample\"><strong>Coding Ligatures &amp; Native Mono Stems</strong><pre class=\"font-lab-pre\">fn route(x: u32) -&gt; bool {{ x === 0 || x != 1 &amp;&amp; x &lt;= 9 &amp;&amp; x &gt;= 2 }}\n\
match state {{ Ok(v) =&gt; v |&gt; verify &lt;| gate, _ =&gt; 0..=10, /* docs */ // note }}\n\
AVATAR WAVE  MWmw HNhn  0123456789  a e f g k l r y  &lt;-&gt;  ::</pre></div>\n\
<div class=\"font-lab-sample\"><strong>Box Drawing &amp; Powerline Seams</strong><pre class=\"font-lab-pre font-lab-box\">┌──────┐  ╔══════╗  ╭──────╮\n\
│  OK  │  ║ PASS ║  │ LIVE │\n\
└──────┘  ╚══════╝  ╰──────╯\n\
\u{E900} sharbh \u{E0B0} \u{E0A0} main \u{E0B0} \u{E935} \u{E936} \u{F1617}</pre></div>\n\
<div class=\"font-lab-sample\"><strong>Devanagari, Greek, Math &amp; Sanskrit IAST</strong><p class=\"font-lab-line\">शर्भ · धर्म · धर्में · स्वि · अग्नि · प्रत्यङ्गिरा · Śarabheśvara · ∀x ∈ ℝ, λ ≠ ∅, Ω ≤ π</p></div>\n\
</div>\n\
</section>\n\
<h2>Webfont Slices &amp; Budgets</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Slice</th><th>Unicode Range</th><th>Delivery</th></tr></thead><tbody>\
<tr><td><code>latin</code></td><td>ASCII, arrows, Box Drawing, Block Elements, coding ligatures</td><td>Content-hashed WOFF 1.0 (<code>immutable</code>)</td></tr>\
<tr><td><code>scripts</code></td><td>Extended Latin, Sanskrit IAST, Greek, Math, Devanagari</td><td>Loaded on demand via <code>unicode-range</code></td></tr>\
<tr><td><code>symbols</code></td><td>Trinity icons (<code>U+E900..=U+E936</code>), Powerline, Nerd Font icons</td><td>Loaded on demand via <code>unicode-range</code></td></tr>\
</tbody></table></div>\n\
<p class=\"muted\">Zero font binaries are committed to Git. Run <code>cargo xtask font web-subset --out-dir target/web-fonts</code> locally to rebuild all 13 deterministic slices.</p>\n",
    )
}

fn render_brand_page(
    resolver: &UrlResolver,
    p: &DocPrefix,
    target: SiteTarget,
    wallpapers: &[crate::ingest::WallpaperEntry],
) -> String {
    let tokens = [
        (
            "obsidian-canvas",
            "--srx-bg",
            "swatch--bg-d",
            "#0D1117",
            "swatch--bg-l",
            "#FFFFFF",
            "Canvas surface",
        ),
        (
            "slate-panel",
            "--srx-panel",
            "swatch--panel-d",
            "#161D29",
            "swatch--panel-l",
            "#EEF2F6",
            "Panel and reader surface",
        ),
        (
            "forged-rust",
            "--srx-accent",
            "swatch--accent-d",
            "#EA580C",
            "swatch--accent-l",
            "#C2410C",
            "Primary brand accent",
        ),
        (
            "molten-amber",
            "--srx-warn",
            "swatch--warn-d",
            "#F59E0B",
            "swatch--warn-l",
            "#92400E",
            "Warning and caution signal",
        ),
        (
            "focus-gold",
            "--srx-focus",
            "swatch--focus-d",
            "#FDE68A",
            "swatch--focus-l",
            "#0369A1",
            "2 px keyboard focus ring",
        ),
        (
            "signal-red",
            "--srx-danger",
            "swatch--danger-d",
            "#F87171",
            "swatch--danger-l",
            "#B91C1C",
            "Fail, Blocked, Disqualified",
        ),
        (
            "precision-sky",
            "--srx-info",
            "swatch--info-d",
            "#38BDF8",
            "swatch--info-l",
            "#0369A1",
            "Info and Foundation signal",
        ),
        (
            "verified-green",
            "--srx-ok",
            "swatch--ok-d",
            "#4ADE80",
            "swatch--ok-l",
            "#166534",
            "Pass, Interop, Airgap-Local",
        ),
        (
            "ink-primary",
            "--srx-ink",
            "swatch--ink-d",
            "#F8FAFC",
            "swatch--ink-l",
            "#0F172A",
            "Primary headline ink",
        ),
        (
            "slate-muted",
            "--srx-muted",
            "swatch--muted-d",
            "#94A3B8",
            "swatch--muted-l",
            "#475569",
            "Secondary captions",
        ),
    ];
    let mut s = format!(
        "<div class=\"eyebrow\">{} DESIGN SYSTEM &amp; VISUAL GALLERY</div>\n\
<h1>Brand Kit &amp; 10-Family Trinity Studio</h1>\n\
<p class=\"lead\">Preview every Trinity theme family and the CVD-Safe overlay from <code>brand/tokens.toml</code> (10 symmetric families plus High Contrast, 22 themes, 44 states) strictly on this studio page.</p>\n\
<div class=\"btn-row\"><a class=\"btn btn-primary\" href=\"{}\">Design System Spec {}</a><a class=\"btn\" href=\"{}\">Iconography Spec {}</a><a class=\"btn\" href=\"{}\">Icon System Spec {}</a><a class=\"btn\" href=\"{}\">Font Guide {}</a><a class=\"btn\" href=\"{}\">Voice Kit {}</a></div>\n\
<input class=\"filter-input\" type=\"checkbox\" id=\"brand-preview-light\">\
<label class=\"btn\" for=\"brand-preview-light\">Toggle Light / Dark Card Preview</label>\
<div class=\"brand-preview-box\"><strong>Sharbh Preview Card</strong><p>Primary CTA contrast passes WCAG AA/AAA in both modes.</p><span class=\"preview-cta\">Explore Tools</span></div>\n\
<h2>Live 10-Family Trinity Switcher</h2>\n\
<p class=\"muted\">Select any family card below to preview it live across this page, then toggle Light, Auto, or Dark in the header.</p>\n",
        icon("palette"),
        resolver.href(&format!("{}/design-system/", p.guides)),
        icon("arrow-right"),
        resolver.href(&format!("{}/iconography/", p.guides)),
        icon("arrow-right"),
        resolver.href(&format!("{}/icons/", p.guides)),
        icon("arrow-right"),
        resolver.href(&format!("{}/fonts/", p.guides)),
        icon("arrow-right"),
        resolver.href(&format!("{}/voice-kit/", p.guides)),
        icon("arrow-right")
    );
    for (idx, &(radio_id, _, _, _, _, _)) in THEME_FAMILIES.iter().enumerate() {
        let checked = if idx == 0 { " checked" } else { "" };
        s.push_str(&format!(
            "<input class=\"theme-radio\" type=\"radio\" name=\"srx-fam\" id=\"{radio_id}\"{checked}>"
        ));
    }
    s.push_str("<div class=\"grid-5\">\n");
    for &(radio_id, slug, name, subtitle, _, _) in &THEME_FAMILIES[..THEME_FAMILIES.len() - 1] {
        s.push_str(&format!(
            "<label class=\"card family-card\" for=\"{radio_id}\"><span class=\"family-card-head\"><span class=\"theme-dot theme-dot--{slug}\"></span><span>{name}</span></span><span class=\"family-card-sub\">{subtitle}</span></label>\n"
        ));
    }
    s.push_str("</div>\n");
    if let Some(&(hc_id, hc_slug, hc_name, hc_sub, _, _)) = THEME_FAMILIES.last() {
        s.push_str(&format!(
            "<div class=\"a11y-baseline-bar\">\
<label class=\"family-card\" for=\"{hc_id}\"><span class=\"family-card-head\"><span class=\"theme-dot theme-dot--{hc_slug}\"></span><span>{hc_name}</span></span><span class=\"family-card-sub\">{hc_sub}</span></label>\
<label class=\"filter-pill\" for=\"cvd-safe\">Toggle CVD-Safe Overlay</label>\
</div>\n"
        ));
    }
    s.push_str(
        "<h2>Core Token Table</h2>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Token</th><th>CSS Variable</th><th>Dark</th><th>Light</th><th>Role</th></tr></thead><tbody>\n",
    );
    for (name, var, dc, dark, lc, light, role) in tokens {
        s.push_str(&format!(
            "<tr><td><code>{name}</code></td><td><code>{var}</code></td><td class=\"nowrap\"><span class=\"swatch {dc}\"></span><code>{dark}</code></td><td class=\"nowrap\"><span class=\"swatch {lc}\"></span><code>{light}</code></td><td>{role}</td></tr>\n"
        ));
    }
    s.push_str(&format!(
        "</tbody></table></div>\n\
<h2>Sharbh Nerd Font Typography</h2>\n\
<p class=\"muted\">First-party clean-room <code>Apache-2.0</code> font suite (14 TrueType variants across Normal UI sans, Mono coding ligatures, and Symbols fallback). Self-hosted subsetted WOFF 1.0 webfonts are built automatically in CI (<code>0 B</code> font binaries in Git); install locally with <code>cargo xtask font install</code>.</p>\n\
<p><a class=\"btn btn-primary\" href=\"{}\">Open Live Font Specimen {}</a></p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Profile Slug</th><th>Source</th><th>SPDX</th><th>UI Family</th><th>Monospace Family</th></tr></thead><tbody>\n\
<tr><td><code>sharbh-nf</code></td><td><code>first-party-sidecar</code></td><td><code>Apache-2.0</code></td><td><code>Sharbh Nerd Font</code></td><td><code>Sharbh Mono Nerd Font</code></td></tr>\n\
<tr><td><code>sharbh-nf-mono</code></td><td><code>first-party-sidecar</code></td><td><code>Apache-2.0</code></td><td><code>Sharbh Nerd Font</code></td><td><code>Sharbh Mono Nerd Font Mono</code></td></tr>\n\
<tr><td><code>sharbh-go</code></td><td><code>desktop-sidecar</code></td><td><code>BSD-3-Clause</code></td><td><code>Go</code></td><td><code>Go Mono</code></td></tr>\n\
<tr><td><code>system-native</code></td><td><code>os</code></td><td><code>Host OS</code></td><td><code>system-ui</code></td><td><code>ui-monospace</code></td></tr>\n\
</tbody></table></div>\n\
<div class=\"brand-preview-box font-specimen-sans\"><strong>Sharbh Nerd Font — Normal UI Sans</strong><p>Regular, <strong>Bold</strong>, and <em>Italic</em> proportional text with OpenType <code>GDEF</code> + <code>GPOS</code> (<code>kern</code> + <code>mark</code> + <code>mkmk</code>), per-glyph bytecode hinting, <code>1,210</code> / <code>1,229</code> glyphs, and <code>516</code> PUA icons.</p><p><code class=\"font-specimen-mono\">fn main() -&gt; Result&lt;(), Error&gt; {{ a != b &amp;&amp; c &gt;= d }}</code></p><p class=\"muted\">Devanagari <code>GSUB</code> <code>dev2</code>/<code>deva</code> (<code>akhn</code>, <code>rphf</code>, <code>blwf</code>, <code>half</code>, <code>vatu</code>, <code>cjct</code>, <code>pres</code>): शर्भ · धर्म · धर्में · स्वि · अग्नि · प्रत्यङ्गिरा</p></div>\n\
<h2>Sharbh Clean-Room Apache-2.0 Icon System</h2>\n\
<p class=\"muted\">First-party clean-room <code>Apache-2.0</code> icon system (<code>734</code> total icons: <code>55</code> Trinity <code>U+E900..=U+E936</code>, <code>158</code> ADE UI, <code>100</code> File/Folder, and <code>421</code> Nerd v3 in <code>14.8 KiB</code> zero-dependency <code>0.25 px</code> packed vector IR; zero third-party Lucide assets). Preview locally with <code>cargo xtask icons preview</code>.</p>\n\
<div class=\"grid-5\">\n",
        html_escape(&resolver.href("/fonts/")),
        icon("arrow-right"),
    ));
    let showcase_icons: &[(&str, &str)] = &[
        ("sharbh-mark", "Trinity"),
        ("sharbh-trishula", "Trinity"),
        ("shulni-lang", "Trinity"),
        ("prangri-gui", "Trinity"),
        ("sharbh-checkpoint", "Trinity"),
        ("git-branch", "ADE UI"),
        ("terminal", "ADE UI"),
        ("shield", "ADE UI"),
        ("palette", "ADE UI"),
        ("sun-moon", "ADE UI"),
        ("file-rust", "File"),
        ("file-shulni", "File"),
        ("folder-src", "Folder"),
        ("file-markdown", "File"),
        ("file-toml", "File"),
    ];
    for &(id, tier) in showcase_icons {
        if let Some(svg) = crate::theme::showcase_icon(id) {
            s.push_str(&format!(
                "<div class=\"icon-tile\">{svg}<div class=\"icon-tile-meta\"><code>{id}</code><span class=\"icon-tile-tier\">{tier}</span></div></div>\n"
            ));
        }
    }
    s.push_str(
        "</div>\n<h2>Brand Asset Gallery</h2>\n\
<section class=\"brand-carousel\" aria-roledescription=\"carousel\" aria-label=\"Brand Asset Gallery\">\n\
<input class=\"carousel-radio\" type=\"checkbox\" id=\"art-manual\">\n\
<div class=\"carousel-toolbar\"><span class=\"carousel-hint\">Scroll-snap rail (0 Hz idle) &middot; Hover to zoom</span><label class=\"carousel-toggle\" for=\"art-manual\"><span class=\"carousel-dot-live\" aria-hidden=\"true\"></span> Auto-glide</label></div>\n\
<div class=\"carousel-viewport\" tabindex=\"0\">\n\
<div class=\"carousel-track\">\n",
    );
    let wide_gallery: &[(&str, &str, &str, bool, bool)] = &[
        (
            "trinity-banner.jpg",
            "Trinity Panoramic Banner",
            "gallery-img--wide",
            true,
            false,
        ),
        (
            "social-preview.png",
            "GitHub Social Preview",
            "gallery-img--banner",
            false,
            true,
        ),
        (
            "hero.jpg",
            "Sharbh Flagship Hero",
            "gallery-img--wide",
            false,
            false,
        ),
        (
            "social-banner.jpg",
            "Trinity Social Card",
            "gallery-img--wide",
            false,
            false,
        ),
        (
            "demo.gif",
            "Animated Hero Demo",
            "gallery-img--wide",
            false,
            false,
        ),
        (
            "terminal-dark.svg",
            "Terminal Preview",
            "gallery-img--svg",
            false,
            true,
        ),
        (
            "topology-dark.svg",
            "Platform Topology",
            "gallery-img--svg",
            false,
            true,
        ),
        (
            "budgets-dark.svg",
            "Target Budgets",
            "gallery-img--svg",
            false,
            true,
        ),
        (
            "typography-dark.svg",
            "Sharbh Nerd Font Specimen",
            "gallery-img--svg",
            false,
            true,
        ),
    ];
    let wide_len = wide_gallery.len();
    let mut wide_primary = String::new();
    let mut wide_clone = String::new();
    let mut wide_dots = String::new();
    for (idx, (file, label, img_cls, full_width, contain)) in wide_gallery.iter().enumerate() {
        let prev = (idx + wide_len - 1) % wide_len;
        let next = (idx + 1) % wide_len;
        let url = resolver.asset(&format!("brand/{file}"));
        let (w, h) = brand_asset_dimensions(file);
        let media_cls = if *contain {
            "carousel-media carousel-media--contain"
        } else {
            "carousel-media"
        };
        let badge = format!("{w}&times;{h}");
        let card_cls = if *full_width {
            "carousel-slide gallery-card gallery-card--full"
        } else {
            "carousel-slide gallery-card"
        };
        wide_primary.push_str(&format!(
            "<figure id=\"brand-art-{idx}\" class=\"{card_cls}\"><div class=\"{media_cls}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"{label}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{url}\">{file}</a><a class=\"carousel-btn\" href=\"#brand-art-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#brand-art-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n"
        ));
        wide_clone.push_str(&format!(
            "<figure class=\"carousel-slide gallery-card\"><div class=\"{media_cls}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" tabindex=\"-1\" href=\"{url}\">{file}</a></span></figcaption></figure>\n"
        ));
        wide_dots.push_str(&format!(
            "<a class=\"carousel-dot\" href=\"#brand-art-{idx}\">{label}</a>"
        ));
    }
    s.push_str(&format!(
        "<div class=\"carousel-group\">\n{wide_primary}</div>\n<div class=\"carousel-group carousel-group--clone\" aria-hidden=\"true\">\n{wide_clone}</div>\n</div>\n</div>\n<nav class=\"carousel-dots\" aria-label=\"Brand artwork slides\">{wide_dots}</nav>\n</section>\n<h3>Emblems &amp; Marks</h3>\n\
<section class=\"brand-carousel\" aria-roledescription=\"carousel\" aria-label=\"Emblems and Marks\">\n\
<input class=\"carousel-radio\" type=\"checkbox\" id=\"mark-manual\">\n\
<div class=\"carousel-toolbar\"><span class=\"carousel-hint\">Scroll-snap rail (0 Hz idle) &middot; Hover to zoom</span><label class=\"carousel-toggle\" for=\"mark-manual\"><span class=\"carousel-dot-live\" aria-hidden=\"true\"></span> Auto-glide</label></div>\n\
<div class=\"carousel-viewport\" tabindex=\"0\">\n\
<div class=\"carousel-track carousel-track--marks\">\n"
    ));
    let marks_gallery: &[(&str, &str, &str, &str)] = &[
        ("face.jpg", "Sharbh Face Card", "gallery-img--portrait", ""),
        ("emblem.jpg", "Sharbh Emblem", "gallery-img--square", ""),
        ("icon.jpg", "Sharbh App Icon", "gallery-img--square", ""),
        (
            "mark.svg",
            "Sharbh Mark",
            "gallery-img--square",
            " carousel-media--contain",
        ),
        (
            "mono.svg",
            "Sharbh Monochrome",
            "gallery-img--mono",
            " carousel-media--contain carousel-media--mono",
        ),
    ];
    let mark_len = marks_gallery.len();
    let mut mark_primary = String::new();
    let mut mark_clone = String::new();
    let mut mark_dots = String::new();
    for (idx, (file, label, img_cls, extra_media)) in marks_gallery.iter().enumerate() {
        let prev = (idx + mark_len - 1) % mark_len;
        let next = (idx + 1) % mark_len;
        let url = resolver.asset(&format!("brand/{file}"));
        let (w, h) = brand_asset_dimensions(file);
        let badge = format!("{w}&times;{h}");
        mark_primary.push_str(&format!(
            "<figure id=\"brand-mark-{idx}\" class=\"carousel-slide carousel-slide--compact gallery-card\"><div class=\"carousel-media carousel-media--square{extra_media}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"{label}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{url}\">{file}</a><a class=\"carousel-btn\" href=\"#brand-mark-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#brand-mark-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n"
        ));
        mark_clone.push_str(&format!(
            "<figure class=\"carousel-slide carousel-slide--compact gallery-card\"><div class=\"carousel-media carousel-media--square{extra_media}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" tabindex=\"-1\" href=\"{url}\">{file}</a></span></figcaption></figure>\n"
        ));
        mark_dots.push_str(&format!(
            "<a class=\"carousel-dot\" href=\"#brand-mark-{idx}\">{label}</a>"
        ));
    }
    s.push_str(&format!(
        "<div class=\"carousel-group\">\n{mark_primary}</div>\n<div class=\"carousel-group carousel-group--clone\" aria-hidden=\"true\">\n{mark_clone}</div>\n</div>\n</div>\n<nav class=\"carousel-dots\" aria-label=\"Emblems and marks slides\">{mark_dots}</nav>\n</section>\n<h3>Wallpapers</h3>\n"
    ));
    let wp_total = wallpapers.len();
    let wp_desktop = wallpapers
        .iter()
        .filter(|w| w.device_kind == "desktop")
        .count();
    let wp_ultrawide = wallpapers
        .iter()
        .filter(|w| w.device_kind == "ultrawide")
        .count();
    let wp_mobile = wallpapers
        .iter()
        .filter(|w| w.device_kind == "mobile")
        .count();
    s.push_str(&format!(
        "<div class=\"wp-stage\">\n\
<input class=\"carousel-radio\" type=\"radio\" name=\"wp-filter\" id=\"wp-all\" checked>\
<input class=\"carousel-radio\" type=\"radio\" name=\"wp-filter\" id=\"wp-desktop\">\
<input class=\"carousel-radio\" type=\"radio\" name=\"wp-filter\" id=\"wp-ultrawide\">\
<input class=\"carousel-radio\" type=\"radio\" name=\"wp-filter\" id=\"wp-mobile\">\n\
<div class=\"wp-filter-bar\" role=\"group\" aria-label=\"Filter wallpapers by device\">\
<label class=\"wp-filter-pill\" for=\"wp-all\">All ({wp_total})</label>\
<label class=\"wp-filter-pill\" for=\"wp-desktop\">Desktop 16:9 ({wp_desktop})</label>\
<label class=\"wp-filter-pill\" for=\"wp-ultrawide\">Ultrawide 21:9 ({wp_ultrawide})</label>\
<label class=\"wp-filter-pill\" for=\"wp-mobile\">Mobile 9:19.5 ({wp_mobile})</label>\
</div>\n\
<section class=\"brand-carousel\" aria-roledescription=\"carousel\" aria-label=\"Wallpapers\">\n\
<input class=\"carousel-radio\" type=\"checkbox\" id=\"wp-manual\">\n\
<div class=\"carousel-toolbar\"><span class=\"carousel-hint\">Scroll-snap rail (0 Hz idle) &middot; Hover to zoom</span><label class=\"carousel-toggle\" for=\"wp-manual\"><span class=\"carousel-dot-live\" aria-hidden=\"true\"></span> Auto-glide</label></div>\n\
<div class=\"carousel-viewport\" tabindex=\"0\">\n\
<div class=\"carousel-track carousel-track--wallpapers\">\n"
    ));
    let mut wp_primary = String::new();
    let mut wp_clone = String::new();
    let mut wp_dots = String::new();
    let mut wp_rows = String::new();
    for (idx, wp) in wallpapers.iter().enumerate() {
        let prev = if wp_total == 0 {
            0
        } else {
            (idx + wp_total - 1) % wp_total
        };
        let next = if wp_total == 0 {
            0
        } else {
            (idx + 1) % wp_total
        };
        let file = html_escape(&wp.filename);
        let label = html_escape(&wp.label);
        let device = html_escape(&wp.device_label);
        let res = html_escape(&wp.resolution);
        let kind = html_escape(&wp.device_kind);
        match target {
            SiteTarget::Website => {
                let url = html_escape(&resolver.asset(&format!("wallpapers/{}", wp.filename)));
                wp_primary.push_str(&format!(
                    "<figure id=\"wp-slide-{idx}\" data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media\"><span class=\"carousel-badge\">{device} &middot; {res}</span><img src=\"{url}\" alt=\"{label} — {device} ({res})\" width=\"{}\" height=\"{}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{url}\" download=\"{file}\">Download</a><a class=\"carousel-btn\" href=\"#wp-slide-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#wp-slide-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n",
                    wp.width, wp.height
                ));
                wp_clone.push_str(&format!(
                    "<figure data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media\"><span class=\"carousel-badge\">{device} &middot; {res}</span><img src=\"{url}\" alt=\"\" width=\"{}\" height=\"{}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" tabindex=\"-1\" href=\"{url}\" download=\"{file}\">Download</a></span></figcaption></figure>\n",
                    wp.width, wp.height
                ));
                wp_rows.push_str(&format!(
                    "<tr data-wp=\"{kind}\"><td>{device}</td><td class=\"nowrap\"><code>{res}</code></td><td>{label}</td><td><a href=\"{url}\" download=\"{file}\">{file}</a></td></tr>\n"
                ));
            }
            SiteTarget::GhPages => {
                let url = format!("https://sharbh.dev/assets/wallpapers/{file}");
                wp_primary.push_str(&format!(
                    "<figure id=\"wp-slide-{idx}\" data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media carousel-media--gh\"><span class=\"status-pill status-pill--accent\">{device}</span><h3>{label}</h3><p class=\"muted\"><code>{res}</code></p></div><figcaption class=\"gallery-label\"><a href=\"{url}\" rel=\"noopener noreferrer\">{file}</a><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"#wp-slide-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#wp-slide-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n"
                ));
                wp_clone.push_str(&format!(
                    "<figure data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media carousel-media--gh\"><span class=\"status-pill status-pill--accent\">{device}</span><h3>{label}</h3><p class=\"muted\"><code>{res}</code></p></div><figcaption class=\"gallery-label\"><a tabindex=\"-1\" href=\"{url}\" rel=\"noopener noreferrer\">{file}</a></figcaption></figure>\n"
                ));
                wp_rows.push_str(&format!(
                    "<tr data-wp=\"{kind}\"><td>{device}</td><td class=\"nowrap\"><code>{res}</code></td><td>{label}</td><td><a href=\"{url}\" rel=\"noopener noreferrer\">{file}</a></td></tr>\n"
                ));
            }
        }
        wp_dots.push_str(&format!(
            "<a class=\"carousel-dot\" data-wp=\"{kind}\" href=\"#wp-slide-{idx}\">{label}</a>"
        ));
    }
    let print_dark_url = html_escape(&resolver.asset("print/mark-dark.svg"));
    let print_light_url = html_escape(&resolver.asset("print/mark-light.svg"));
    let print_sticker_url = html_escape(&resolver.asset("print/sticker-diecut.svg"));
    s.push_str(&format!(
        "<div class=\"carousel-group\">\n{wp_primary}</div>\n<div class=\"carousel-group carousel-group--clone\" aria-hidden=\"true\">\n{wp_clone}</div>\n</div>\n</div>\n<nav class=\"carousel-dots\" aria-label=\"Wallpaper slides\">{wp_dots}</nav>\n</section>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Device</th><th>Resolution</th><th>Artwork</th><th>Download</th></tr></thead><tbody>\n{wp_rows}</tbody></table></div>\n</div>\n\
<h3 id=\"print-pack\">Print &amp; Sticker Vector Pack</h3>\n\
<p class=\"muted\">Print-flattened Register A vector masters for personal laptop stickers and free non-profit meetup giveaways under <a href=\"https://github.com/SharbhDev/sharbh/blob/main/TRADEMARKS.md\" rel=\"noopener noreferrer\">TRADEMARKS.md</a>.</p>\n\
<div class=\"grid-3 print-pack-grid\">\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--dark\"><span class=\"carousel-badge\">256&times;256 &middot; SVG</span><img src=\"{print_dark_url}\" alt=\"Sharbh dark-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Dark Substrate Mark</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_dark_url}\" download=\"sharbh-mark-dark.svg\">Download</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--light\"><span class=\"carousel-badge\">256&times;256 &middot; SVG</span><img src=\"{print_light_url}\" alt=\"Sharbh light-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Light Substrate Mark</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_light_url}\" download=\"sharbh-mark-light.svg\">Download</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--dark\"><span class=\"carousel-badge\">300&times;300 &middot; SVG</span><img src=\"{print_sticker_url}\" alt=\"Sharbh die-cut sticker artwork with bleed and cut contour\" width=\"300\" height=\"300\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Die-Cut Sticker</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_sticker_url}\" download=\"sharbh-sticker-diecut.svg\">Download</a></span></figcaption></figure>\n\
</div>\n\
<h2 id=\"origin\">Why the Name Sharbh?</h2>\n\
<div class=\"card prose\"><p>In classical Indian iconography, <strong>Sharabha</strong> (<em>Sharabheshwara</em>) is an eight-armed winged guardian that calms unchecked force. In the Sharbh Trinity, Sharbh governs parallel workers through one calm, fail-closed Rust kernel.</p>\
<p class=\"muted\">Trinity brand kits: <a href=\"https://shulni.dev/brand/\" rel=\"noopener noreferrer\">shulni.dev/brand/</a> &middot; <a href=\"https://prangri.dev/brand/\" rel=\"noopener noreferrer\">prangri.dev/brand/</a>. Exploration drafts and social media packs are excluded from public site builds.</p></div>\n"
    ));
    s
}
